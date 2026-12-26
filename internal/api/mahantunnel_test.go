package api

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestTunnelProxy(t *testing.T) {
	defer func(s string) { TunnelSocket = s }(TunnelSocket)
	TunnelSocket = filepath.Join(t.TempDir(), "c.sock")
	h := (&Server{}).Routes()
	get := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Cookie", "session=secret")
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(b)
	}
	// Without the agent the page learns that, and the router works on.
	if c, b := get("GET", "/api/v1/tunnel/status", ""); c != 503 || !strings.Contains(b, `"installed": false`) {
		t.Errorf("no agent: %d %s", c, b)
	}
	l, err := net.Listen("unix", TunnelSocket)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie")+r.Header.Get("Authorization") != "" {
			t.Error("the panel's session went to the agent")
		}
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, r.Method+" "+r.URL.Path+" "+string(b))
	})}
	go func() { _ = s.Serve(l) }()
	defer s.Close()
	if c, b := get("POST", "/api/v1/tunnel/services/abc/confirm", "{}"); c != 200 || b != "POST /services/abc/confirm {}" {
		t.Errorf("proxy: %d %s", c, b)
	}
	if c, _ := get("GET", "/api/v1/tunnel/../system", ""); c == 200 {
		t.Error("path escape")
	}
}
