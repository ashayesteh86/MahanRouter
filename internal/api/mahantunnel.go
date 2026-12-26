package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// TunnelSocket is the local API of the Mahan Tunnel agent. That agent runs
// as its own user and holds the device's key; mahan-agent only forwards
// what the signed-in panel asks.
var TunnelSocket = "/run/mahan-tunnel/control.sock"

var tunnelProxy = &httputil.ReverseProxy{
	Rewrite: func(p *httputil.ProxyRequest) {
		p.Out.URL.Scheme, p.Out.URL.Host = "http", "mahan-tunnel"
		p.Out.URL.Path = strings.TrimPrefix(p.In.URL.Path, "/api/v1/tunnel")
		p.Out.URL.RawPath = ""
		// The panel's session is none of the agent's business.
		p.Out.Header.Del("Cookie")
		p.Out.Header.Del("Authorization")
	},
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", TunnelSocket)
		},
		ResponseHeaderTimeout: 90 * time.Second,
		IdleConnTimeout:       time.Minute,
	},
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"installed": false, "code": "agent_down",
			"error": "the Mahan Tunnel agent is not running on this router"})
	},
}

func (s *Server) mahanTunnel(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	tunnelProxy.ServeHTTP(w, r)
}
