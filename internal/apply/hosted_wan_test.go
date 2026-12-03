package apply

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseCGCONTRDP(t *testing.T) {
	du := "recv: \n+CGCONTRDP: 0,5,\"mtnirancell.MNC003.MCC424.GPRS\",\"\",\"\",\"91.74.74.74\",\"94.200.200.200\",\"\",\"\",0,,0,,,,,,,,,,,,0\n\nOK\n"
	if d := parseCGCONTRDP(du); len(d) != 2 || d[0] != "91.74.74.74" || d[1] != "94.200.200.200" {
		t.Fatalf("du: %v", d)
	}
	// local address and gateway filled in: still only fields 6 and 7
	full := "+CGCONTRDP: 1,5,\"internet\",\"10.1.2.3.255.255.255.248\",\"10.1.2.1\",\"8.8.8.8\",\"8.8.4.4\"\n"
	if d := parseCGCONTRDP(full); len(d) != 2 || d[0] != "8.8.8.8" {
		t.Fatalf("full: %v", d)
	}
	if d := parseCGCONTRDP("+CME ERROR: 100\n"); len(d) != 0 {
		t.Fatalf("error: %v", d)
	}
}

func TestResolvFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "resolv.conf.auto")
	writeResolv(p, []string{"91.74.74.74", "94.200.200.200"})
	b, _ := os.ReadFile(p)
	if string(b) != "nameserver 91.74.74.74\nnameserver 94.200.200.200\n" {
		t.Fatalf("%q", b)
	}
	if r := readResolv(p); len(r) != 2 || r[1] != "94.200.200.200" {
		t.Fatalf("%v", r)
	}
}
