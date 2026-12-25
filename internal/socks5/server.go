// Package socks5 is the server side of SOCKS5 (RFC 1928) with optional
// username/password authentication (RFC 1929), for the client end of a
// tunnel stream. Only CONNECT is supported. Domain names are resolved
// here, through a Cache, which is what socks5h clients expect.
package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Protocol constants of RFC 1928 and RFC 1929.
const (
	Version = 0x05

	MethodNoAuth       = 0x00
	MethodUserPass     = 0x02
	MethodNoAcceptable = 0xff

	userPassVersion = 0x01

	CmdConnect      = 0x01
	CmdBind         = 0x02
	CmdUDPAssociate = 0x03

	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04

	RepSucceeded           = 0x00
	RepGeneralFailure      = 0x01
	RepNotAllowed          = 0x02
	RepNetworkUnreachable  = 0x03
	RepHostUnreachable     = 0x04
	RepConnectionRefused   = 0x05
	RepTTLExpired          = 0x06
	RepCommandNotSupported = 0x07
	RepAddrNotSupported    = 0x08
)

// Defaults of Server.
const (
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultDialTimeout      = 5 * time.Second
	// fallbackDelay is how long the first address family gets before the
	// other one is tried in parallel (RFC 8305).
	fallbackDelay = 300 * time.Millisecond
	// maxPending bounds what the user may send before the target is
	// connected: the handshake plus early data.
	maxPending = 64 << 10
)

// Server configures the SOCKS5 sessions of one proxy.
type Server struct {
	// Users, when not empty, requires username/password authentication
	// with one of these username → password pairs.
	Users map[string]string
	// Cache resolves domain names; nil uses a private cache.
	Cache *Cache
	// DialTimeout bounds connecting to the target, every address included.
	DialTimeout time.Duration
	// HandshakeTimeout bounds the time from the start of a session to its
	// CONNECT request.
	HandshakeTimeout time.Duration
	// Dial connects to one address; nil uses a net.Dialer with keep-alive.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	once sync.Once
}

func (s *Server) init() {
	s.once.Do(func() {
		if s.Cache == nil {
			s.Cache = NewCache(CacheOptions{})
		}
		if s.DialTimeout <= 0 {
			s.DialTimeout = DefaultDialTimeout
		}
		if s.HandshakeTimeout <= 0 {
			s.HandshakeTimeout = DefaultHandshakeTimeout
		}
		if s.Dial == nil {
			d := &net.Dialer{KeepAlive: 30 * time.Second}
			s.Dial = d.DialContext
		}
	})
}

// Serve starts a session and returns its user-facing end: write the user's
// bytes to it and read what goes back to the user. It runs the handshake,
// connects to the target and then carries the user's data to the target
// and back. CloseWrite passes the user's end of input on; Close ends the
// session. A refused request reads as its reply followed by io.EOF.
//
// onConnect, when not nil, is called once the session's CONNECT request
// has been tried, with the requested target and the outcome.
//
// The returned connection is meant for a single writer and a single reader
// goroutine, as stream.Relay uses it.
func (s *Server) Serve(ctx context.Context, onConnect func(target string, err error)) net.Conn {
	s.init()
	ctx, cancel := context.WithCancel(ctx)
	c := &conn{srv: s, ctx: ctx, cancel: cancel, onConnect: onConnect}
	c.cond = sync.NewCond(&c.mu)
	go c.handshake()
	return c
}

type state int

const (
	stHandshake state = iota
	stEstablished
	stRefused // the reply was queued; reads end with io.EOF after it
	stClosed
)

// conn is the user-facing end of a session.
type conn struct {
	srv       *Server
	ctx       context.Context
	cancel    context.CancelFunc
	onConnect func(target string, err error)

	// wmu serialises writes to the target, so that early data the user
	// sent during the handshake reaches it before later writes.
	wmu sync.Mutex

	mu    sync.Mutex
	cond  *sync.Cond
	st    state
	in    []byte // user bytes not consumed by the handshake yet
	inEOF bool   // the user ended its input
	out   []byte // reply bytes not read yet
	// target is set once st is stEstablished.
	target net.Conn
}

var errHandshakeTimeout = errors.New("socks5: handshake timed out")

// Write takes the user's bytes: handshake bytes and early data before the
// target is connected, data for the target after.
func (c *conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	for {
		switch c.st {
		case stClosed:
			c.mu.Unlock()
			return 0, net.ErrClosed
		case stRefused:
			// Discard: the user reads the refusal and the end of the stream.
			c.mu.Unlock()
			return len(p), nil
		case stEstablished:
			c.mu.Unlock()
			c.wmu.Lock()
			defer c.wmu.Unlock()
			return c.target.Write(p)
		}
		if c.inEOF {
			c.mu.Unlock()
			return 0, errors.New("socks5: write after CloseWrite")
		}
		if len(c.in) < maxPending {
			c.in = append(c.in, p...)
			c.cond.Broadcast()
			c.mu.Unlock()
			return len(p), nil
		}
		c.cond.Wait()
	}
}

// CloseWrite passes the end of the user's input on.
func (c *conn) CloseWrite() error {
	c.mu.Lock()
	switch c.st {
	case stHandshake:
		c.inEOF = true
		c.cond.Broadcast()
		c.mu.Unlock()
		return nil
	case stEstablished:
		c.mu.Unlock()
		c.wmu.Lock()
		defer c.wmu.Unlock()
		return closeWrite(c.target)
	default:
		c.mu.Unlock()
		return nil
	}
}

// Read returns the replies, then the target's data.
func (c *conn) Read(p []byte) (int, error) {
	c.mu.Lock()
	for {
		if len(c.out) > 0 {
			n := copy(p, c.out)
			c.out = c.out[n:]
			c.mu.Unlock()
			return n, nil
		}
		switch c.st {
		case stEstablished:
			t := c.target
			c.mu.Unlock()
			return t.Read(p)
		case stRefused:
			c.mu.Unlock()
			return 0, io.EOF
		case stClosed:
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		c.cond.Wait()
	}
}

func (c *conn) Close() error {
	c.mu.Lock()
	c.st = stClosed
	t := c.target
	c.cond.Broadcast()
	c.mu.Unlock()
	c.cancel()
	if t != nil {
		return t.Close()
	}
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	if t := c.established(); t != nil {
		return t.LocalAddr()
	}
	return addr("socks5")
}

func (c *conn) RemoteAddr() net.Addr {
	if t := c.established(); t != nil {
		return t.RemoteAddr()
	}
	return addr("socks5")
}

func (c *conn) SetDeadline(t time.Time) error      { return nil }
func (c *conn) SetReadDeadline(t time.Time) error  { return nil }
func (c *conn) SetWriteDeadline(t time.Time) error { return nil }

func (c *conn) established() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st == stEstablished {
		return c.target
	}
	return nil
}

type addr string

func (a addr) Network() string { return "socks5" }
func (a addr) String() string  { return string(a) }

// readFull reads len(p) handshake bytes from what the user wrote.
func (c *conn) readFull(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p) > 0 {
		if c.st != stHandshake {
			return net.ErrClosed
		}
		if len(c.in) > 0 {
			n := copy(p, c.in)
			c.in = c.in[n:]
			p = p[n:]
			c.cond.Broadcast() // a writer may wait for room
			continue
		}
		if c.inEOF {
			return io.ErrUnexpectedEOF
		}
		if c.ctx.Err() != nil {
			return errHandshakeTimeout
		}
		c.cond.Wait()
	}
	return nil
}

func (c *conn) reply(b []byte) {
	c.mu.Lock()
	c.out = append(c.out, b...)
	c.cond.Broadcast()
	c.mu.Unlock()
}

// refuse queues a final reply and ends the session after it.
func (c *conn) refuse(b []byte) {
	c.mu.Lock()
	if c.st == stHandshake {
		c.out = append(c.out, b...)
		c.st = stRefused
		c.in = nil
	}
	c.cond.Broadcast()
	c.mu.Unlock()
}

// handshake runs the session up to the CONNECT reply.
func (c *conn) handshake() {
	timer := time.AfterFunc(c.srv.HandshakeTimeout, func() {
		c.mu.Lock()
		if c.st == stHandshake {
			c.cancel()
		}
		c.cond.Broadcast()
		c.mu.Unlock()
	})
	defer timer.Stop()

	if !c.negotiate() {
		return
	}
	host, port, rep, err := c.readRequest()
	if !timer.Stop() || err != nil {
		c.refuse(nil) // timed out, or the request is unreadable
		return
	}
	if rep != RepSucceeded {
		c.refuse(replyBytes(rep, nil))
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	t, err := c.connect(host, port)
	if c.onConnect != nil {
		c.onConnect(target, err)
	}
	if err != nil {
		c.refuse(replyBytes(replyCode(err), nil))
		return
	}

	// Switch to established, then flush the early data the user sent
	// with or after its request before any later write reaches the target.
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	if c.st != stHandshake {
		c.mu.Unlock()
		_ = t.Close()
		return
	}
	c.out = append(c.out, replyBytes(RepSucceeded, t.LocalAddr())...)
	c.st, c.target = stEstablished, t
	early, eof := c.in, c.inEOF
	c.in = nil
	c.cond.Broadcast()
	c.mu.Unlock()
	if len(early) > 0 {
		if _, err := t.Write(early); err != nil {
			_ = t.Close() // the next read fails and the stream aborts
			return
		}
	}
	if eof {
		_ = closeWrite(t)
	}
}

// negotiate runs method selection and, when required, authentication.
func (c *conn) negotiate() bool {
	var hdr [2]byte
	if c.readFull(hdr[:]) != nil || hdr[0] != Version {
		c.refuse(nil)
		return false
	}
	methods := make([]byte, hdr[1])
	if c.readFull(methods) != nil {
		c.refuse(nil)
		return false
	}
	want := byte(MethodNoAuth)
	if len(c.srv.Users) > 0 {
		want = MethodUserPass
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == want
	}
	if !offered {
		c.refuse([]byte{Version, MethodNoAcceptable})
		return false
	}
	c.reply([]byte{Version, want})
	if want == MethodUserPass {
		return c.authenticate()
	}
	return true
}

// authenticate runs the RFC 1929 subnegotiation.
func (c *conn) authenticate() bool {
	var b [1]byte
	if c.readFull(b[:]) != nil || b[0] != userPassVersion {
		c.refuse(nil)
		return false
	}
	user, ok := c.readString()
	if !ok {
		return false
	}
	pass, ok := c.readString()
	if !ok {
		return false
	}
	valid := 0
	for u, p := range c.srv.Users {
		valid |= subtle.ConstantTimeCompare([]byte(u), user) & subtle.ConstantTimeCompare([]byte(p), pass)
	}
	if valid != 1 {
		c.refuse([]byte{userPassVersion, 0x01})
		return false
	}
	c.reply([]byte{userPassVersion, 0x00})
	return true
}

// readString reads a length-prefixed string of RFC 1929.
func (c *conn) readString() ([]byte, bool) {
	var n [1]byte
	if c.readFull(n[:]) != nil {
		c.refuse(nil)
		return nil, false
	}
	s := make([]byte, n[0])
	if c.readFull(s) != nil {
		c.refuse(nil)
		return nil, false
	}
	return s, true
}

// readRequest reads the request. It returns a reply code other than
// RepSucceeded for a well-formed request it does not serve, and an error
// when the request cannot be read.
func (c *conn) readRequest() (host string, port uint16, rep byte, err error) {
	var hdr [4]byte
	if err = c.readFull(hdr[:]); err != nil {
		return
	}
	if hdr[0] != Version {
		return "", 0, 0, fmt.Errorf("socks5: request version %d", hdr[0])
	}
	switch hdr[3] {
	case AtypIPv4, AtypIPv6:
		b := make([]byte, 4)
		if hdr[3] == AtypIPv6 {
			b = make([]byte, 16)
		}
		if err = c.readFull(b); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(b)
		host = ip.Unmap().String()
	case AtypDomain:
		var n [1]byte
		if err = c.readFull(n[:]); err != nil {
			return
		}
		b := make([]byte, n[0])
		if err = c.readFull(b); err != nil {
			return
		}
		host = string(b)
		if host == "" {
			rep = RepHostUnreachable
		}
	default:
		// The address cannot be skipped without knowing its length, so
		// nothing after it can be read: refuse.
		return "", 0, RepAddrNotSupported, nil
	}
	var p [2]byte
	if err = c.readFull(p[:]); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(p[:])
	if rep == RepSucceeded && hdr[1] != CmdConnect {
		rep = RepCommandNotSupported
	}
	return host, port, rep, nil
}

// connect resolves host and connects to it, trying the addresses the way
// RFC 8305 describes: the first family in order, the other one in parallel
// after a short delay.
func (c *conn) connect(host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(c.ctx, c.srv.DialTimeout)
	defer cancel()
	addrs, err := c.srv.Cache.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	t, err := dialAddrs(ctx, c.srv.Dial, addrs, port)
	if err != nil && ctx.Err() == nil && c.ctx.Err() == nil {
		// Every address failed: the answer may be stale.
		c.srv.Cache.Forget(host)
	}
	return t, err
}

func dialAddrs(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error),
	addrs []netip.Addr, port uint16) (net.Conn, error) {
	var primary, fallback []netip.Addr
	for _, a := range addrs {
		if len(primary) == 0 || a.Is4() == primary[0].Is4() {
			primary = append(primary, a)
		} else {
			fallback = append(fallback, a)
		}
	}
	if len(fallback) == 0 {
		return dialSerial(ctx, dial, primary, port)
	}

	type result struct {
		c   net.Conn
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2)
	primaryFailed := make(chan struct{})
	go func() {
		c, err := dialSerial(ctx, dial, primary, port)
		if err != nil {
			close(primaryFailed)
		}
		results <- result{c, err}
	}()
	go func() {
		t := time.NewTimer(fallbackDelay)
		defer t.Stop()
		select {
		case <-t.C:
		case <-primaryFailed:
		case <-ctx.Done():
			results <- result{err: ctx.Err()}
			return
		}
		c, err := dialSerial(ctx, dial, fallback, port)
		results <- result{c, err}
	}()
	var first error
	for i := range 2 {
		r := <-results
		if r.err == nil {
			cancel()
			if i == 0 {
				go func() { // close a connection the other race may still win
					if r := <-results; r.c != nil {
						_ = r.c.Close()
					}
				}()
			}
			return r.c, nil
		}
		if first == nil {
			first = r.err
		}
	}
	return nil, first
}

// dialSerial tries addrs in order, giving each a share of the time left as
// Go's own dialer does.
func dialSerial(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error),
	addrs []netip.Addr, port uint16) (net.Conn, error) {
	var first error
	for i, a := range addrs {
		if err := ctx.Err(); err != nil {
			if first == nil {
				first = err
			}
			break
		}
		actx := ctx
		if deadline, ok := ctx.Deadline(); ok && i < len(addrs)-1 {
			share := time.Until(deadline) / time.Duration(len(addrs)-i)
			share = max(share, min(2*time.Second, time.Until(deadline)))
			var cancel context.CancelFunc
			actx, cancel = context.WithTimeout(ctx, share)
			defer cancel()
		}
		c, err := dial(actx, "tcp", netip.AddrPortFrom(a, port).String())
		if err == nil {
			return c, nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = errors.New("socks5: no addresses")
	}
	return nil, first
}

// replyCode maps a resolution or connection error to a reply code.
func replyCode(err error) byte {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return RepHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		return RepConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return RepNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return RepHostUnreachable
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return RepHostUnreachable
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return RepNotAllowed
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return RepHostUnreachable
	}
	return RepGeneralFailure
}

// replyBytes encodes a reply with the bound address bnd, or 0.0.0.0:0.
func replyBytes(rep byte, bnd net.Addr) []byte {
	ap := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	if ta, ok := bnd.(*net.TCPAddr); ok {
		ap = ta.AddrPort()
	}
	ip := ap.Addr().Unmap()
	b := []byte{Version, rep, 0x00}
	if ip.Is4() {
		b = append(b, AtypIPv4)
	} else {
		b = append(b, AtypIPv6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
