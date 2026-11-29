package config

import (
	"net"
	"net/http"
	"time"
)

type httpServer struct{ handler http.Handler }

func (s *httpServer) serve(ln net.Listener) error {
	srv := &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}
