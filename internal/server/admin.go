package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/pipe"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
)

// ErrNoClient reports a client that is not connected.
var ErrNoClient = errors.New("client is not connected")

// DialClient opens a stream to the internal proxy name of the named
// client and returns its server end. Each call takes one work connection
// from the client's pool until the stream ends.
func (s *Server) DialClient(ctx context.Context, clientName, name string) (net.Conn, error) {
	s.mu.Lock()
	var ss *session
	for _, x := range s.sessions {
		if x.client.Name == clientName {
			ss = x
			break
		}
	}
	s.mu.Unlock()
	if ss == nil {
		return nil, ErrNoClient
	}
	ours, user := pipe.New()
	p := &proxy{spec: proto.ProxySpec{Name: name}}
	errc := make(chan error, 1)
	go func() { errc <- ss.openStream(user, p) }()
	select {
	case err := <-errc:
		if err != nil {
			_ = ours.Close()
			_ = user.Close()
			return nil, err
		}
		return ours, nil
	case <-ctx.Done():
		_ = ours.Close()
		// A stream that opens anyway ends at once on the closed pipe.
		return nil, ctx.Err()
	}
}

// AdminHandler serves the client list at /clients and, when withPprof,
// proxies /clients/<name>/debug/pprof/ to that client's pprof handlers.
// Clients must enable remote_pprof for the latter.
func (s *Server) AdminHandler(withPprof bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /clients", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.PoolStats())
	})
	if withPprof {
		mux.HandleFunc("/clients/{name}/debug/pprof/", func(w http.ResponseWriter, r *http.Request) {
			name := r.PathValue("name")
			rest := strings.TrimPrefix(r.URL.Path, "/clients/"+name)
			rp := &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.Out.URL.Scheme = "http"
					pr.Out.URL.Host = "client"
					pr.Out.URL.Path = rest
					pr.Out.URL.RawPath = ""
					pr.Out.Host = "client"
				},
				Transport: &http.Transport{
					// One stream per request, so the work connection goes
					// back to the pool when the response ends.
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return s.DialClient(ctx, name, proto.PprofProxy)
					},
				},
				ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
					code := http.StatusBadGateway
					if errors.Is(err, ErrNoClient) {
						code = http.StatusNotFound
					}
					http.Error(w, err.Error(), code)
				},
			}
			rp.ServeHTTP(w, r)
		})
	}
	return mux
}
