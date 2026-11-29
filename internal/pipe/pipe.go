// Package pipe provides an in-memory full-duplex net.Conn pair with
// half-close, for streams whose local end is inside the process, such as
// the client's pprof handlers.
package pipe

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// New returns the two ends of a pipe. Writes block until the other end
// reads. CloseWrite ends one direction; Close ends both.
func New() (net.Conn, net.Conn) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return &Conn{r: ar, w: aw, local: addr("pipe-a"), remote: addr("pipe-b")},
		&Conn{r: br, w: bw, local: addr("pipe-b"), remote: addr("pipe-a")}
}

// Conn is one end of a pipe. Deadlines are accepted and ignored.
type Conn struct {
	r             *io.PipeReader
	w             *io.PipeWriter
	local, remote net.Addr
	once          sync.Once
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		err = net.ErrClosed
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if errors.Is(err, io.ErrClosedPipe) {
		err = net.ErrClosed
	}
	return n, err
}

// CloseWrite makes the other end read io.EOF.
func (c *Conn) CloseWrite() error { return c.w.Close() }

func (c *Conn) Close() error {
	c.once.Do(func() {
		_ = c.w.Close()
		_ = c.r.CloseWithError(io.ErrClosedPipe)
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr                { return c.local }
func (c *Conn) RemoteAddr() net.Addr               { return c.remote }
func (c *Conn) SetDeadline(t time.Time) error      { return nil }
func (c *Conn) SetReadDeadline(t time.Time) error  { return nil }
func (c *Conn) SetWriteDeadline(t time.Time) error { return nil }

type addr string

func (a addr) Network() string { return "pipe" }
func (a addr) String() string  { return string(a) }

// Listener hands out the server ends of pipes made by Dial.
type Listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// NewListener returns a listener with no connections yet.
func NewListener() *Listener {
	return &Listener{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Dial returns the client end of a new pipe whose other end Accept yields.
func (l *Listener) Dial() (net.Conn, error) {
	a, b := New()
	select {
	case l.conns <- b:
		return a, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *Listener) Addr() net.Addr { return addr("pipe") }
