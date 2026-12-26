#!/usr/bin/env bash
# Mahan Tunnel lab (root, systemd): the agent runs from its real unit file,
# with the sandbox and the user number of the image, behind the rendered
# firewall with "output: drop". The server is the mock with a real frps.
#
#   make build frpc frps && sudo tests/lab/tunnel.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ ! -e /run/mahan-tunnel ] || { echo "/run/mahan-tunnel exists: is this a router?"; exit 1; }
LAB=$(mktemp -d /var/lib/mahan-tunnel-lab.XXXXXX) # not /tmp or /home: the unit cannot see those
RT=mt-rt SRV=mt-srv UNIT=mahan-tunnel-lab
PASS=0 FAIL=0 PIDS=()
cleanup() {
  systemctl stop $UNIT 2>/dev/null || true
  rm -f /run/systemd/system/mahan-tunnel-lab.service /run/systemd/system/mahan-tunnel-lab.service.d/lab.conf
  rmdir /run/systemd/system/mahan-tunnel-lab.service.d 2>/dev/null || true
  rm -f /run/userdb/mahan-tunnel.user /run/userdb/mahan-tunnel.group /run/userdb/580.user /run/userdb/580.group
  systemctl daemon-reload
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  for ns in $RT $SRV; do ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del $ns 2>/dev/null || true; done
  rm -rf "${LAB:?}"
}
trap cleanup EXIT
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
check_not() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
retry() { for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
retry_long() { for _ in $(seq 80); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

mkdir -p "$LAB/srv" "$LAB/root" "$LAB/state" "$LAB/key"; chmod 755 "$LAB"; chown 580:580 "$LAB/key"; chmod 700 "$LAB/key"
cp bin/mahan-tunnel bin/frpc bin/frps bin/mahan-agent bin/mrctl "$LAB/"
go build -o "$LAB/tunnel-mock" ./tests/lab/tunnel-mock

echo "== topology"
for ns in $RT $SRV; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add wan0 netns $RT type veth peer name up0 netns $SRV
ip -n $RT link add lan0 type dummy
ip -n $RT addr add 100.64.7.2/24 dev wan0; ip -n $RT link set wan0 up
ip -n $RT addr add 192.168.77.1/24 dev lan0; ip -n $RT link set lan0 up
ip -n $SRV addr add 100.64.7.1/24 dev up0; ip -n $SRV addr add 100.64.7.3/24 dev up0; ip -n $SRV link set up0 up
ip -n $RT route add default via 100.64.7.1
printf '127.0.0.1 localhost\n100.64.7.1 api.tunnel.test\n100.64.7.3 connect.tunnel.test\n' > "$LAB/hosts"

echo "== server"
ip netns exec $SRV "$LAB/tunnel-mock" -dir "$LAB/srv" -frps "$LAB/frps" -api 100.64.7.1:443 -connect 100.64.7.3:443 \
  -visitors 100.64.7.1:80 -observed 203.0.113.9 > "$LAB/token" 2> "$LAB/mock.log" & PIDS+=($!)
retry test -s "$LAB/token" || { cat "$LAB/mock.log"; exit 1; }
TOKEN=$(cat "$LAB/token")

echo "== router"
cat > "$LAB/lab.yaml" <<YAML
version: 1
system: {hostname: tunnel-lab}
interfaces:
  - {name: wan0, type: ethernet, match_device: wan0, addressing: static, addresses: [100.64.7.2/24]}
  - {name: lan0, type: ethernet, match_device: lan0, addressing: static, addresses: [192.168.77.1/24]}
interface_lists: {WAN: [wan0], LAN: [lan0]}
firewall:
  policy: {input: drop, forward: drop, output: drop}
  filter:
    - {chain: input, action: accept, connection_state: "established,related"}
    - {chain: input, action: accept, in_interface: lo}
    - {chain: output, action: accept, connection_state: "established,related"}
    - {chain: output, action: accept, out_interface: lo}
mahan_tunnel: {domain: tunnel.test}
YAML
ip netns exec $RT "$LAB/mahan-agent" --no-reload --root "$LAB/root" --state "$LAB/state" --socket "$LAB/agent.sock" 2> "$LAB/agent.log" & PIDS+=($!)
retry test -S "$LAB/agent.sock"
MR() { "$LAB/mrctl" --socket "$LAB/agent.sock" "$@"; }
MR load "$LAB/lab.yaml" >/dev/null
MR commit -m lab >/dev/null
check "domain rendered" grep -q tunnel.test "$LAB/root/etc/mahan-router/tunnel.json"
ip netns exec $RT nft -f "$LAB/root/etc/nftables.d/mahan-router.nft"

# The unit as shipped; only paths, name lookup and namespace differ.
cp packaging/systemd/mahan-tunnel.service /run/systemd/system/$UNIT.service
mkdir -p /run/systemd/system/$UNIT.service.d
cat > /run/systemd/system/$UNIT.service.d/lab.conf <<CONF
[Unit]
After=
[Service]
ExecStart=
ExecStart=$LAB/mahan-tunnel -state $LAB/key -config $LAB/root/etc/mahan-router/tunnel.json -frpc $LAB/frpc
StateDirectory=
ReadWritePaths=$LAB/key
Environment=SSL_CERT_FILE=$LAB/srv/ca.crt
BindReadOnlyPaths=$LAB/hosts:/etc/hosts
NetworkNamespacePath=/run/netns/$RT
CONF
# The image makes this user with sysusers.d; here it exists only in /run.
if ! getent passwd mahan-tunnel >/dev/null; then
  mkdir -p /run/userdb
  echo '{"userName":"mahan-tunnel","uid":580,"gid":580,"disposition":"system"}' > /run/userdb/mahan-tunnel.user
  echo '{"groupName":"mahan-tunnel","gid":580,"disposition":"system"}' > /run/userdb/mahan-tunnel.group
  ln -sf mahan-tunnel.user /run/userdb/580.user; ln -sf mahan-tunnel.group /run/userdb/580.group
fi
systemctl daemon-reload
systemctl start $UNIT
retry test -S /run/mahan-tunnel/control.sock || { journalctl -u $UNIT -n 20 --no-pager -o cat; exit 1; }

API() { curl -s -m 60 --unix-socket "$LAB/agent.sock" -X "$1" "http://x/api/v1/tunnel$2" ${3:+-d "$3"}; }
state() { API GET /status | grep -q "$1"; }
same() { [ "$1" = "$2" ]; }
KEY=$LAB/key/identity.json
check "status through mahan-agent" state '"installed":true'
check "runs as user 580, not root" same "$(ps -o uid= -p "$(systemctl show -p MainPID --value $UNIT)" | tr -d ' ')" 580
check "key: mode 600, owner 580" same "$(stat -c '%a %u' "$KEY")" "600 580"
check "socket: mode 600" same "$(stat -c %a /run/mahan-tunnel/control.sock)" 600
API POST /enroll "{\"token\":\"$TOKEN\"}" > "$LAB/enroll.json"
check "enrolled" grep -q '"enrolled":true' "$LAB/enroll.json"
check "connected through the firewall (output: drop)" retry state '"state":"connected"'
check_not "others stay blocked on port 443" ip netns exec $RT curl -sk -m 2 https://100.64.7.1/
check "listens on no outside address" same "$(ip netns exec $RT ss -Hltn | awk '{print $4}' | grep -vcE '^127\.')" 0
check "CGNAT found" retry state '"nat":"cgnat"'

echo "== service on the router: asks, then works"
mkdir "$LAB/www"; echo tunnel-lab-page > "$LAB/www/index.html"
ip netns exec $RT python3 -m http.server 8000 --bind 192.168.77.1 --directory "$LAB/www" >/dev/null 2>&1 & PIDS+=($!)
S='{"id":"","name":"Panel","type":"http","hostname":"panel.tunnel.test","target_host":"192.168.77.1","target_port":8000,"access":"public","enabled":true}'
API POST /services "{\"service\":$S}" > "$LAB/ask.json"
check "needs a confirmation" grep -q confirm_management "$LAB/ask.json"
API POST /services "{\"service\":$S,\"confirm\":true}" >/dev/null
visit() { ip netns exec $SRV curl -s -m 3 -H 'Host: panel.tunnel.test' http://100.64.7.1/ | grep -q tunnel-lab-page; }
check "visitor reaches it" retry visit

echo "== secrets"
SEED=$(sed 's/.*"private_key":"\([^"]*\)".*/\1/' "$KEY")
curl -s --unix-socket "$LAB/agent.sock" -X POST http://x/api/v1/backup > "$LAB/backup.yaml"
check "backup has the domain" grep -q 'domain: tunnel.test' "$LAB/backup.yaml"
check_not "backup has no key, token or device id" grep -qF -e private_key -e mht_ -e device_id -e "$SEED" "$LAB/backup.yaml"
check_not "config history has none either" grep -rqaF -e mht_ -e "$SEED" "$LAB/state"
journalctl -u $UNIT --since "-5min" -o cat --no-pager > "$LAB/journal"; cat "$LAB/agent.log" >> "$LAB/journal"
check "logs were written" grep -q "tunnel connected" "$LAB/journal"
check_not "logs hold no key or token" grep -qF -e mht_ -e "$SEED" -e session_token "$LAB/journal"

echo "== restart, expiry, renewal"
systemctl restart $UNIT
check "reconnects by itself after a restart" retry visit
mock() { ip netns exec $SRV curl -s -X POST http://127.0.0.1:8089/mock/"$1"; }
mock expire
check "expired subscription closes the tunnel" retry_long state subscription_expired
check_not "service is gone" visit
mock renew; API POST /connect "{}" >/dev/null # it also retries by itself, once a minute
check "renewal brings it back" retry visit
echo; echo "tunnel lab: $PASS passed, $FAIL failed"
[ $FAIL = 0 ] || { tail -30 "$LAB/journal"; exit 1; }
