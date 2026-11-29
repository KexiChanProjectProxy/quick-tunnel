// Package tcp is the plain TCP transport.
package tcp

import (
	"context"
	"net"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
)

// KeepAlive is the TCP keepalive period on tunnel connections, a backstop
// for peers that vanish without closing.
const KeepAlive = 30 * time.Second

// Dialer returns a DialFunc that connects to addr.
func Dialer(addr string) transport.DialFunc {
	d := &net.Dialer{KeepAlive: KeepAlive, Timeout: 10 * time.Second}
	return func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}
}

// Listen listens on addr with TCP keepalive on accepted connections.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: KeepAlive}
	return lc.Listen(ctx, "tcp", addr)
}
