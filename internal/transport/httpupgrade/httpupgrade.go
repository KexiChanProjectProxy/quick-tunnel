// Package httpupgrade is the HTTP upgrade transport, wire-compatible in
// spirit with sing-box's v2ray-httpupgrade: an HTTP/1.1 GET with
// "Connection: Upgrade" and "Upgrade: websocket", a 101 answer, and then the
// raw byte stream, with no WebSocket framing.
//
// The client sends its request and the first bytes of the tunnel (the Noise
// handshake) in one write, so the upgrade costs no extra round trip.
package httpupgrade

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// HandshakeTimeout bounds the HTTP exchange on the server.
const HandshakeTimeout = 5 * time.Second

// Options are shared by both sides.
type Options struct {
	// Path is the request path; default "/".
	Path string
	// Host is the Host header the client sends. On the server, a non-empty
	// Host must match.
	Host string
	// Headers are extra request headers the client sends.
	Headers map[string]string
}

func (o Options) path() string {
	if o.Path == "" {
		return "/"
	}
	if !strings.HasPrefix(o.Path, "/") {
		return "/" + o.Path
	}
	return o.Path
}

// ---- client ----

// Dialer wraps inner (TCP, or TCP with TLS) in the HTTP upgrade.
func Dialer(inner transport.DialFunc, opts Options, defaultHost string) transport.DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		raw, err := inner(ctx)
		if err != nil {
			return nil, err
		}
		host := opts.Host
		if host == "" {
			host = defaultHost
		}
		var key [16]byte
		_, _ = rand.Read(key[:])
		wsKey := base64.StdEncoding.EncodeToString(key[:])
		var b strings.Builder
		fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n", opts.path(), host)
		fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", wsKey)
		for k, v := range opts.Headers {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
		b.WriteString("\r\n")
		return &clientConn{Conn: raw, request: []byte(b.String()), wsKey: wsKey}, nil
	}
}

// clientConn sends the upgrade request with its first write and reads the
// response on its first read.
type clientConn struct {
	net.Conn
	wsKey string

	wmu     sync.Mutex
	request []byte // nil once written

	rmu     sync.Mutex
	upgrade bool // response read and accepted
	pre     []byte
}

func (c *clientConn) writeRequestLocked(p []byte) (int, error) {
	buf := append(c.request, p...)
	c.request = nil
	n, err := c.Conn.Write(buf)
	n -= len(buf) - len(p)
	if n < 0 {
		n = 0
	}
	return n, err
}

func (c *clientConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	if c.request != nil {
		defer c.wmu.Unlock()
		return c.writeRequestLocked(p)
	}
	c.wmu.Unlock()
	return c.Conn.Write(p)
}

func (c *clientConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if !c.upgrade {
		if err := c.readResponse(); err != nil {
			return 0, err
		}
	}
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		if len(c.pre) == 0 {
			c.pre = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *clientConn) readResponse() error {
	c.wmu.Lock()
	if c.request != nil {
		if _, err := c.writeRequestLocked(nil); err != nil {
			c.wmu.Unlock()
			return err
		}
	}
	c.wmu.Unlock()
	br := bufio.NewReaderSize(c.Conn, 4096)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return fmt.Errorf("httpupgrade: read response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("httpupgrade: server answered %s", resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return errors.New("httpupgrade: server did not upgrade to websocket")
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "" && got != acceptKey(c.wsKey) {
		return errors.New("httpupgrade: wrong Sec-WebSocket-Accept")
	}
	if n := br.Buffered(); n > 0 {
		c.pre, _ = br.Peek(n)
		c.pre = append([]byte(nil), c.pre...)
	}
	c.upgrade = true
	return nil
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// ---- server ----

// ServerOptions configure the listener.
type ServerOptions struct {
	Options
	// Fallback is where requests that do not match go: empty answers 404,
	// otherwise it is a TCP address the connection is proxied to, request
	// included, so the port can also serve a real site.
	Fallback string
	// OnReject, when set, is told about requests that did not match.
	OnReject func(remote net.Addr, reason string)
}

// Listener accepts upgraded connections from inner.
type Listener struct {
	inner net.Listener
	opts  ServerOptions

	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	errMu  sync.Mutex
	errVal error
}

// NewListener starts accepting on inner. Each connection's HTTP exchange
// runs in its own goroutine, so a slow client does not hold up the others.
func NewListener(inner net.Listener, opts ServerOptions) *Listener {
	l := &Listener{inner: inner, opts: opts, conns: make(chan net.Conn), done: make(chan struct{})}
	go l.acceptLoop()
	return l
}

func (l *Listener) acceptLoop() {
	var delay time.Duration
	for {
		c, err := l.inner.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				time.Sleep(delay)
				continue
			}
			l.errMu.Lock()
			l.errVal = err
			l.errMu.Unlock()
			l.Close()
			return
		}
		delay = 0
		go l.handshake(c)
	}
}

// Accept returns the next upgraded connection.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		l.errMu.Lock()
		defer l.errMu.Unlock()
		if l.errVal != nil {
			return nil, l.errVal
		}
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		_ = l.inner.Close()
	})
	return nil
}

func (l *Listener) Addr() net.Addr { return l.inner.Addr() }

func (l *Listener) reject(c net.Conn, reason string) {
	if l.opts.OnReject != nil {
		l.opts.OnReject(c.RemoteAddr(), reason)
	}
}

func (l *Listener) handshake(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(HandshakeTimeout))
	br := bufio.NewReaderSize(c, 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		l.reject(c, "bad request: "+err.Error())
		_ = c.Close()
		return
	}
	if reason := l.mismatch(req); reason != "" {
		l.reject(c, reason)
		l.fallback(c, br, req)
		return
	}
	var b strings.Builder
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n")
	if key := req.Header.Get("Sec-WebSocket-Key"); key != "" {
		fmt.Fprintf(&b, "Sec-WebSocket-Accept: %s\r\n", acceptKey(key))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	conn := &prefixConn{Conn: c, host: normalizeHost(req.Host)}
	if n := br.Buffered(); n > 0 {
		// The tunnel's first bytes came with the request.
		pre, _ := br.Peek(n)
		conn.pre = append([]byte(nil), pre...)
	}
	select {
	case l.conns <- conn:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *Listener) mismatch(req *http.Request) string {
	if req.Method != http.MethodGet {
		return "method " + req.Method
	}
	if req.URL.Path != l.opts.path() {
		return "path " + req.URL.Path
	}
	if l.opts.Host != "" && !hostMatches(req.Host, l.opts.Host) {
		return "host " + req.Host
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !headerHasToken(req.Header, "Connection", "upgrade") {
		return "not an upgrade"
	}
	return ""
}

func hostMatches(got, want string) bool {
	if h, _, err := net.SplitHostPort(got); err == nil {
		got = h
	}
	if h, _, err := net.SplitHostPort(want); err == nil {
		want = h
	}
	return strings.EqualFold(got, want)
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func (l *Listener) fallback(c net.Conn, br *bufio.Reader, req *http.Request) {
	if l.opts.Fallback == "" {
		_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\nConnection: close\r\n\r\nNot Found\n")
		_ = c.Close()
		return
	}
	backend, err := net.DialTimeout("tcp", l.opts.Fallback, HandshakeTimeout)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	if err := req.Write(backend); err != nil {
		_ = backend.Close()
		_ = c.Close()
		return
	}
	go func() {
		_, _ = io.Copy(backend, br)
		if tc, ok := backend.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(c, backend)
	_ = c.Close()
	_ = backend.Close()
}

// prefixConn replays bytes that were read ahead before reading from Conn,
// and remembers the Host of the upgrade request.
type prefixConn struct {
	net.Conn
	pre  []byte
	host string
}

// UpgradeHost is the Host header of the upgrade request, lower-cased and
// without a port: the name the client, or the CDN in front of the server,
// reached us by.
func (c *prefixConn) UpgradeHost() string { return c.host }

func normalizeHost(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.ToLower(h)
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite half-closes when the underlying connection can.
func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
