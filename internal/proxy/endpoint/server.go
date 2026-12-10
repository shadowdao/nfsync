package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"
)

// Source provides what the endpoint serves.
type Source interface {
	// Healthy reports /healthz: 200 "ok\n", or 503 with reason.
	Healthy() (ok bool, reason string)
	// Status is the /status document, encoded as indented JSON.
	Status() any
	// Gauges is the current state for /metrics.
	Gauges() Gauges
}

// Server limits: the agent's D24 limits (cmd/nfsync newStatusServer). The
// endpoints read no request body and write small documents.
const (
	ReadHeaderTimeout = 5 * time.Second
	ReadTimeout       = 10 * time.Second
	WriteTimeout      = 30 * time.Second
	IdleTimeout       = 60 * time.Second
	MaxHeaderBytes    = 16 << 10
	// ShutdownTimeout bounds the graceful shutdown in Serve.
	ShutdownTimeout = 5 * time.Second
)

// Handler serves GET and HEAD on /healthz, /status and /metrics; other
// methods get 405, other paths 404. Every response carries the agent's
// security headers (nosniff, no-store).
func (m *Metrics) Handler(src Source) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		ok, reason := src.Healthy()
		if !ok {
			if reason == "" {
				reason = "unhealthy"
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(reason + "\n"))
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(src.Status())
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", MetricsContentType)
		m.WriteText(w, src.Gauges())
	})
	return secureHeaders(mux)
}

// secureHeaders sets headers common to every response: no MIME sniffing
// and no caching of the changing state (as the agent's endpoint).
func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, req)
	})
}

// NewServer returns an http.Server for h with the D24 limits.
func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
}

// Serve serves h on ln (normally wrapped with WrapOptionalProxy) until ctx
// is done, then shuts down gracefully (bounded by ShutdownTimeout) and
// returns nil. It returns the server's error if serving fails first. ln is
// closed in both cases.
func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := NewServer(h)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		_ = ln.Close()
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
