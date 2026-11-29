// Package tlswrap wraps a transport in TLS, for deployments behind a CDN or
// a TLS-terminating reverse proxy.
package tlswrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
)

// ClientOptions configure the client side.
type ClientOptions struct {
	ServerName string
	Insecure   bool
	CAFile     string
}

// Dialer wraps inner in a TLS client. ALPN is http/1.1 because HTTP upgrade
// needs HTTP/1.1.
func Dialer(inner transport.DialFunc, opts ClientOptions) (transport.DialFunc, error) {
	cfg := &tls.Config{
		ServerName:         opts.ServerName,
		InsecureSkipVerify: opts.Insecure,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
	}
	if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tlswrap: no certificates in %s", opts.CAFile)
		}
		cfg.RootCAs = pool
	}
	return func(ctx context.Context) (net.Conn, error) {
		raw, err := inner(ctx)
		if err != nil {
			return nil, err
		}
		c := tls.Client(raw, cfg)
		if err := c.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return c, nil
	}, nil
}

// ServerOptions configure the server side.
type ServerOptions struct {
	CertFile, KeyFile string
}

// Listener wraps inner in a TLS server. The TLS handshake runs on the first
// read of each connection, inside whatever deadline the caller set.
func Listener(inner net.Listener, opts ServerOptions) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(inner, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}), nil
}
