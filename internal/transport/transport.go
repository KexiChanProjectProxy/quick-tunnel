// Package transport defines how tunnel connections are dialed and accepted.
// A transport only produces a byte stream; the Noise layer on top of it does
// authentication and encryption, whatever the transport.
package transport

import (
	"context"
	"net"
)

// DialFunc dials one connection to the server.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Names of the transports, which are also bound into the Noise prologue.
const (
	TCP         = "tcp"
	HTTPUpgrade = "httpupgrade"
)
