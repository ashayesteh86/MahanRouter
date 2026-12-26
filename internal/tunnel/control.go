package tunnel

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// Handler is the agent's local API. mahan-agent forwards /api/v1/tunnel/*
// of the signed-in panel to it over a Unix socket that only root and the
// agent itself can open.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	do := func(pattern string, fn func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			out, err := fn(r)
			if err != nil {
				e := asError(err)
				a.opt.Log.Info("request refused", "request", r.Method+" "+r.URL.Path, "code", e.Code)
				reply(w, httpStatus(e.Code), map[string]string{"error": e.Message, "code": e.Code})
				return
			}
			if out == nil {
				out = a.Status()
			}
			reply(w, 200, out)
		})
	}
	do("GET /status", func(*http.Request) (any, error) { return nil, nil })
	do("POST /enroll", func(r *http.Request) (any, error) {
		var q struct {
			Token string `json:"token"`
		}
		if err := decode(r, &q); err != nil {
			return nil, err
		}
		return nil, a.Enroll(r.Context(), q.Token)
	})
	do("POST /connect", func(*http.Request) (any, error) { return nil, a.SetConnect(true) })
	do("POST /disconnect", func(*http.Request) (any, error) { return nil, a.SetConnect(false) })
	do("POST /remove", func(r *http.Request) (any, error) { return nil, a.Remove(r.Context()) })
	do("POST /services", func(r *http.Request) (any, error) {
		var q struct {
			Service Service  `json:"service"`
			Base    *Service `json:"base"`
			Confirm bool     `json:"confirm"`
		}
		if err := decode(r, &q); err != nil {
			return nil, err
		}
		return nil, a.PutService(r.Context(), q.Service, q.Base, q.Confirm)
	})
	do("POST /services/{id}/confirm", func(r *http.Request) (any, error) {
		var q struct {
			Consent string `json:"consent"`
		}
		if err := decode(r, &q); err != nil {
			return nil, err
		}
		return nil, a.ConfirmService(r.PathValue("id"), q.Consent)
	})
	do("DELETE /services/{id}", func(r *http.Request) (any, error) { return nil, a.DeleteService(r.Context(), r.PathValue("id")) })
	do("POST /test", func(r *http.Request) (any, error) {
		var q struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		if err := decode(r, &q); err != nil {
			return nil, err
		}
		d, err := a.Test(r.Context(), q.Host, q.Port)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "ms": float64(d.Round(10*time.Microsecond).Microseconds()) / 1000}, nil
	})
	do("POST /ddns", func(r *http.Request) (any, error) {
		var q struct {
			Enabled bool `json:"enabled"`
		}
		if err := decode(r, &q); err != nil {
			return nil, err
		}
		return nil, a.SetDDNS(r.Context(), q.Enabled)
	})
	return mux
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errf(CodeInvalidRequest, "the request could not be read") // never echo it: it may hold a token
	}
	return nil
}

func httpStatus(code string) int {
	switch code {
	case CodeInvalidRequest:
		return 422
	case CodeNeedsConfirm, CodeOutside, CodeChanged, CodeHostnameTaken, CodeNotEnrolled, CodeNoDomain:
		return 409
	case CodeNotFound:
		return 404
	case CodeInternal:
		return 500
	}
	// Not 401: the panel would take a refused device token for a lost
	// session of its own.
	if contractCodes[code] {
		return 400
	}
	return 502
}

func reply(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		err = errors.New("internal error")
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
