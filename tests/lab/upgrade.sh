#!/usr/bin/env bash
# Upgrade check: an older release (built from its tag) commits a full
# configuration, then this version starts on the same state directory. The
# configuration, its history and every rendered file must stay as they were,
# except for what the new version is known to add.
#   tests/lab/upgrade.sh [tag]
set -euo pipefail
cd "$(dirname "$0")/../.."
OLD=${1:-0.8.0}; W=$(mktemp -d /tmp/mahan-upgrade.XXXXXX); PID=
trap '[ -z "$PID" ] || kill $PID 2>/dev/null; rm -rf "${W:?}"' EXIT
mkdir "$W/src" "$W/old" "$W/new"
git archive "$OLD" | tar -x -C "$W/src"
(cd "$W/src" && CGO_ENABLED=0 go build -ldflags "-X main.version=$OLD" -o "$W/old/" ./cmd/mahan-agent ./cmd/mrctl) & a=$!
CGO_ENABLED=0 go build -ldflags "-X main.version=new" -o "$W/new/" ./cmd/mahan-agent ./cmd/mrctl & b=$!
wait $a; wait $b
start() { # version directory
  "$W/$1/mahan-agent" --no-reload --root "$D/root" --state "$D/state" --socket "$D/$1.sock" 2>>"$D/log" & PID=$!
  M="$W/$1/mrctl --socket $D/$1.sock"
  for _ in $(seq 100); do $M history >/dev/null 2>&1 && return; sleep 0.1; done
  cat "$D/log"; exit 1
}
halt() { kill $PID; wait $PID 2>/dev/null || true; PID=; }
fail=0 n=0
for cfg in tests/lab/lab.yaml examples/*.yaml; do
  n=$((n+1)); D=$W/run$n; mkdir -p "$D/root"
  start old
  $M load "$cfg" >/dev/null; $M commit -m "before the upgrade" >/dev/null
  $M show > "$D/cfg1"; $M history > "$D/hist1"; halt
  cp -a "$D/root" "$D/root1"
  start new
  $M show > "$D/cfg2"; $M history > "$D/hist2"; halt
  r=PASS
  cmp -s "$D/cfg1" "$D/cfg2" && cmp -s "$D/hist1" "$D/hist2" && ! grep -q "level=ERROR" "$D/log" || r=FAIL
  d=$(diff -r "$D/root1" "$D/root" | grep -E '^([<>]|Only)' || true)
  if grep -v 'comment "mahan tunnel agent"' <<<"$d" | grep -q .; then r=FAIL; fi
  echo "  $r  $cfg: configuration and history kept; rendered files differ by: ${d:-nothing}"
  [ $r = PASS ] || { fail=1; tail -5 "$D/log"; }
done
exit $fail
