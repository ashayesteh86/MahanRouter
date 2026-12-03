package store

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The plain store, for systems without the git program: every revision is
// a file revs/<hash>.yaml and revs/log.json lists them, oldest first. The
// running config stays at repo/config.yaml like in the Git store.

// haveGit is a variable so tests can switch the plain store on.
var haveGit = func() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// plain reports whether this store keeps revisions as files. A store that
// already is a Git repository stays one; a store that already has plain
// revisions stays plain even when git is installed later.
func (s *Store) plain() bool {
	if _, err := os.Stat(filepath.Join(s.repo(), ".git")); err == nil {
		return false
	}
	if _, err := os.Stat(s.plainLogPath()); err == nil {
		return true
	}
	return !haveGit()
}

func (s *Store) revDir() string       { return filepath.Join(s.Dir, "revs") }
func (s *Store) plainLogPath() string { return filepath.Join(s.revDir(), "log.json") }

func (s *Store) plainLog() []Revision {
	var log []Revision
	if b, err := os.ReadFile(s.plainLogPath()); err == nil {
		_ = json.Unmarshal(b, &log)
	}
	return log
}

// writeAtomic replaces a file in one step, so a power cut leaves either
// the old or the new content.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) plainCommit(data []byte, message, author string) (string, error) {
	if err := os.MkdirAll(s.revDir(), 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.repo(), 0o700); err != nil {
		return "", err
	}
	log := s.plainLog()
	parent := ""
	if len(log) > 0 {
		parent = log[len(log)-1].Hash
	}
	now := time.Now().UTC().Truncate(time.Second)
	h := sha1.New()
	fmt.Fprintf(h, "%s\n%d\n%s\n%s\n", parent, now.UnixNano(), author, message)
	h.Write(data)
	hash := hex.EncodeToString(h.Sum(nil))
	if err := writeAtomic(filepath.Join(s.revDir(), hash+".yaml"), data); err != nil {
		return "", err
	}
	log = append(log, Revision{Hash: hash, Short: hash[:7], Author: author, Time: now, Message: strings.SplitN(message, "\n", 2)[0]})
	b, err := json.Marshal(log)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(s.plainLogPath(), b); err != nil {
		return "", err
	}
	if err := writeAtomic(filepath.Join(s.repo(), configFile), data); err != nil {
		return "", err
	}
	return hash, nil
}

func (s *Store) plainResolve(rev string) (Revision, error) {
	log := s.plainLog()
	if len(log) == 0 {
		return Revision{}, errors.New("no revisions yet")
	}
	if strings.HasPrefix(rev, "HEAD") {
		n := 0
		if i := strings.IndexByte(rev, '~'); i >= 0 {
			n, _ = strconv.Atoi(rev[i+1:])
		}
		if n >= len(log) {
			return Revision{}, fmt.Errorf("revision %s does not exist", rev)
		}
		return log[len(log)-1-n], nil
	}
	rev = strings.ToLower(rev)
	var found *Revision
	for i := range log {
		if strings.HasPrefix(log[i].Hash, rev) {
			if found != nil {
				return Revision{}, fmt.Errorf("revision %s is ambiguous", rev)
			}
			found = &log[i]
		}
	}
	if found == nil {
		return Revision{}, fmt.Errorf("revision %s does not exist", rev)
	}
	return *found, nil
}

func (s *Store) plainShow(rev string) ([]byte, error) {
	r, err := s.plainResolve(rev)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(s.revDir(), r.Hash+".yaml"))
}

// plainDiff is a unified diff of two small texts (line based, 3 lines of
// context), in the shape `git diff --no-index` prints.
func plainDiff(a, b []byte, labelA, labelB string) string {
	if string(a) == string(b) {
		return ""
	}
	x, y := splitLines(a), splitLines(b)
	n, m := len(x), len(y)
	// longest common subsequence table
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	type op struct {
		kind byte // ' ', '-', '+'
		text string
		ai   int // line index in a before this op
		bi   int
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], i, j})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', x[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}
	const ctx = 3
	var out strings.Builder
	fmt.Fprintf(&out, "diff --git %s %s\n--- %s\n+++ %s\n", labelA, labelB, labelA, labelB)
	for k := 0; k < len(ops); {
		if ops[k].kind == ' ' {
			k++
			continue
		}
		start := k - ctx
		if start < 0 {
			start = 0
		}
		end, last := k, k
		for end < len(ops) && end-last <= 2*ctx {
			if ops[end].kind != ' ' {
				last = end
			}
			end++
		}
		end = last + 1 + ctx
		if end > len(ops) {
			end = len(ops)
		}
		ca, cb := 0, 0
		for _, o := range ops[start:end] {
			if o.kind != '+' {
				ca++
			}
			if o.kind != '-' {
				cb++
			}
		}
		sa, sb := ops[start].ai+1, ops[start].bi+1
		if ca == 0 {
			sa--
		}
		if cb == 0 {
			sb--
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", sa, ca, sb, cb)
		for _, o := range ops[start:end] {
			out.WriteByte(o.kind)
			out.WriteString(o.text)
			out.WriteByte('\n')
		}
		k = end
	}
	return out.String()
}

func splitLines(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
