package store

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlainStore(t *testing.T) {
	old := haveGit
	haveGit = func() bool { return false }
	defer func() { haveGit = old }()

	s := &Store{Dir: t.TempDir()}
	if s.Initialized() {
		t.Fatal("empty store is initialized")
	}
	if err := s.Init([]byte("a: 1\n"), "factory default"); err != nil {
		t.Fatal(err)
	}
	if !s.Initialized() {
		t.Fatal("not initialized")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "repo", ".git")); err == nil {
		t.Fatal("a git repository was made")
	}
	h1, _ := s.Head()
	h2, err := s.Commit([]byte("a: 2\n"), "second\nmore text", "ad min")
	if err != nil || h2 == h1 || len(h2) != 40 {
		t.Fatalf("%q %q %v", h1, h2, err)
	}
	if b, _ := s.Running(); string(b) != "a: 2\n" {
		t.Fatalf("running %q", b)
	}
	if b, err := s.Show("HEAD~1"); err != nil || string(b) != "a: 1\n" {
		t.Fatalf("HEAD~1: %q %v", b, err)
	}
	if b, err := s.Show(h1[:7]); err != nil || string(b) != "a: 1\n" {
		t.Fatalf("short hash: %q %v", b, err)
	}
	if _, err := s.Show("HEAD~2"); err == nil {
		t.Fatal("HEAD~2 exists")
	}
	if _, err := s.Show("../../etc/passwd"); err == nil {
		t.Fatal("bad revision accepted")
	}
	revs, err := s.History(10)
	if err != nil || len(revs) != 2 || revs[0].Hash != h2 || revs[0].Message != "second" || revs[0].Author != "ad_min" || revs[1].Author != "system" {
		t.Fatalf("%+v %v", revs, err)
	}
	// the same content again is still a new revision, like --allow-empty
	h3, _ := s.Commit([]byte("a: 2\n"), "again", "admin")
	if h3 == h2 {
		t.Fatal("same hash for a new revision")
	}
	// a store that is plain stays plain when git appears
	haveGit = old
	if !s.plain() {
		t.Fatal("plain store switched to git")
	}
	if r, _ := s.History(1); len(r) != 1 || r[0].Hash != h3 {
		t.Fatalf("%+v", r)
	}
}

func TestGitStoreStaysGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	s := &Store{Dir: t.TempDir()}
	if err := s.Init([]byte("a: 1\n"), "init"); err != nil {
		t.Fatal(err)
	}
	old := haveGit
	haveGit = func() bool { return false }
	defer func() { haveGit = old }()
	if s.plain() {
		t.Fatal("git store switched to plain")
	}
}

func TestPlainDiff(t *testing.T) {
	a := "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"
	b := "l1\nl2\nl3\nl4\nX5\nl6\nl7\nl8\nl9\nl10\nl11\n"
	d := plainDiff([]byte(a), []byte(b), "running", "candidate")
	for _, want := range []string{"--- running\n+++ candidate\n", "@@ -2,9 +2,10 @@\n", "-l5\n+X5\n", " l10\n+l11\n"} {
		if !strings.Contains(d, want) {
			t.Errorf("diff lacks %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, " l1\n") {
		t.Errorf("too much context:\n%s", d)
	}
	if plainDiff([]byte(a), []byte(a), "a", "b") != "" {
		t.Error("equal texts differ")
	}
	if d := plainDiff(nil, []byte("x\n"), "a", "b"); !strings.Contains(d, "@@ -0,0 +1,1 @@\n+x\n") {
		t.Errorf("add to empty:\n%s", d)
	}
	// the result must apply: check with patch when it is there
	if _, err := exec.LookPath("patch"); err == nil {
		dir := t.TempDir()
		f := filepath.Join(dir, "f")
		os.WriteFile(f, []byte(a), 0o600)
		cmd := exec.Command("patch", "-s", f)
		cmd.Stdin = strings.NewReader(d0(a, b))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("patch: %v %s", err, out)
		}
		if got, _ := os.ReadFile(f); string(got) != b {
			t.Fatalf("patched: %q", got)
		}
	}
}

func d0(a, b string) string { return plainDiff([]byte(a), []byte(b), "f", "f") }
