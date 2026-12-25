package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeResolver answers from a map and counts lookups.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	calls   map[string]int
	delay   time.Duration
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	a, ok := r.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]netip.Addr(nil), a...), nil
}

func (r *fakeResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

// echo listens on loopback and echoes each connection, then half-closes.
func echo(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

// session pairs a Server session with a net.Pipe so the test can speak to
// it as a user would, relaying in both directions as stream.Relay does.
func session(t *testing.T, s *Server) (user net.Conn, connected <-chan error) {
	t.Helper()
	ch := make(chan error, 1)
	sc := s.Serve(context.Background(), func(target string, err error) { ch <- err })
	user, side := net.Pipe()
	go func() { // user → session
		_, _ = io.Copy(sc, side)
		_ = sc.(interface{ CloseWrite() error }).CloseWrite()
	}()
	go func() { // session → user
		_, _ = io.Copy(side, sc)
		_ = side.Close()
	}()
	t.Cleanup(func() { user.Close(); sc.Close() })
	_ = user.SetDeadline(time.Now().Add(10 * time.Second))
	return user, ch
}

func domainRequest(host string, port uint16) []byte {
	b := []byte{Version, CmdConnect, 0, AtypDomain, byte(len(host))}
	b = append(b, host...)
	return binary.BigEndian.AppendUint16(b, port)
}

func readN(t *testing.T, c net.Conn, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return b
}

// readReply reads a reply and returns its code and bound address.
func readReply(t *testing.T, c net.Conn) (byte, netip.AddrPort) {
	t.Helper()
	h := readN(t, c, 4)
	if h[0] != Version || h[2] != 0 {
		t.Fatalf("bad reply header % x", h)
	}
	var ip netip.Addr
	switch h[3] {
	case AtypIPv4:
		ip, _ = netip.AddrFromSlice(readN(t, c, 4))
	case AtypIPv6:
		ip, _ = netip.AddrFromSlice(readN(t, c, 16))
	default:
		t.Fatalf("reply address type %d", h[3])
	}
	p := readN(t, c, 2)
	return h[1], netip.AddrPortFrom(ip, binary.BigEndian.Uint16(p))
}

func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
		t.Fatalf("expected the end of the stream, got %q, %v", b, err)
	}
}

func TestConnectByDomainWithEarlyData(t *testing.T) {
	addr := echo(t)
	r := &fakeResolver{answers: map[string][]netip.Addr{"echo.internal": {netip.MustParseAddr("127.0.0.1")}}}
	s := &Server{Cache: NewCache(CacheOptions{Resolver: r})}
	user, connected := session(t, s)

	// Greeting, request and early data in one write, as optimistic
	// clients send them.
	msg := []byte{Version, 2, 0x80, MethodNoAuth}
	msg = append(msg, domainRequest("ECHO.internal", uint16(addr.Port))...)
	msg = append(msg, "hello"...)
	go func() { _, _ = user.Write(msg); _, _ = user.Write([]byte(" world")) }()

	if m := readN(t, user, 2); !bytes.Equal(m, []byte{Version, MethodNoAuth}) {
		t.Fatalf("method reply % x", m)
	}
	rep, bnd := readReply(t, user)
	if rep != RepSucceeded || bnd.Addr() != netip.MustParseAddr("127.0.0.1") || bnd.Port() == 0 {
		t.Fatalf("reply %d %v", rep, bnd)
	}
	if err := <-connected; err != nil {
		t.Fatal(err)
	}
	if got := readN(t, user, 11); string(got) != "hello world" {
		t.Fatalf("echo %q", got)
	}
	if r.count("echo.internal") != 1 {
		t.Fatalf("lookups: %v", r.calls)
	}
}

func TestConnectByIPv4AndIPv6(t *testing.T) {
	addr := echo(t)
	s := &Server{}
	user, _ := session(t, s)
	req := []byte{Version, 1, MethodNoAuth, Version, CmdConnect, 0, AtypIPv4, 127, 0, 0, 1}
	req = binary.BigEndian.AppendUint16(req, uint16(addr.Port))
	_, _ = user.Write(req)
	readN(t, user, 2)
	if rep, _ := readReply(t, user); rep != RepSucceeded {
		t.Fatalf("IPv4 reply %d", rep)
	}

	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	ln6.Close()
	user6, _ := session(t, s)
	req = []byte{Version, 1, MethodNoAuth, Version, CmdConnect, 0, AtypIPv6}
	req = append(req, net.IPv6loopback...)
	req = binary.BigEndian.AppendUint16(req, 1) // nothing listens on port 1
	_, _ = user6.Write(req)
	readN(t, user6, 2)
	if rep, _ := readReply(t, user6); rep != RepConnectionRefused {
		t.Fatalf("IPv6 refused reply %d", rep)
	}
	expectEOF(t, user6)
}

func TestRefusals(t *testing.T) {
	r := &fakeResolver{}
	s := &Server{Cache: NewCache(CacheOptions{Resolver: r})}

	t.Run("no acceptable method", func(t *testing.T) {
		user, _ := session(t, s)
		_, _ = user.Write([]byte{Version, 1, MethodUserPass})
		if m := readN(t, user, 2); !bytes.Equal(m, []byte{Version, MethodNoAcceptable}) {
			t.Fatalf("method reply % x", m)
		}
		expectEOF(t, user)
	})
	t.Run("not socks5", func(t *testing.T) {
		user, _ := session(t, s)
		_, _ = user.Write([]byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0})
		expectEOF(t, user)
	})
	for _, tc := range []struct {
		name string
		req  []byte
		rep  byte
	}{
		{"bind", []byte{Version, CmdBind, 0, AtypIPv4, 127, 0, 0, 1, 0, 80}, RepCommandNotSupported},
		{"udp associate", []byte{Version, CmdUDPAssociate, 0, AtypIPv4, 0, 0, 0, 0, 0, 0}, RepCommandNotSupported},
		{"address type", []byte{Version, CmdConnect, 0, 0x05, 1, 2, 3}, RepAddrNotSupported},
		{"empty domain", []byte{Version, CmdConnect, 0, AtypDomain, 0, 0, 80}, RepHostUnreachable},
		{"unknown host", domainRequest("nowhere.internal", 80), RepHostUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, _ := session(t, s)
			_, _ = user.Write(append([]byte{Version, 1, MethodNoAuth}, tc.req...))
			readN(t, user, 2)
			rep, bnd := readReply(t, user)
			if rep != tc.rep || bnd != netip.AddrPortFrom(netip.IPv4Unspecified(), 0) {
				t.Fatalf("reply %d %v, want %d", rep, bnd, tc.rep)
			}
			expectEOF(t, user)
		})
	}
}

func TestUserPass(t *testing.T) {
	addr := echo(t)
	s := &Server{Users: map[string]string{"alice": "secret", "bob": "hunter2"}}
	auth := func(user, pass string) []byte {
		b := []byte{Version, 2, MethodNoAuth, MethodUserPass, userPassVersion, byte(len(user))}
		b = append(b, user...)
		b = append(b, byte(len(pass)))
		return append(b, pass...)
	}

	user, _ := session(t, s)
	req := append(auth("bob", "hunter2"), Version, CmdConnect, 0, AtypIPv4, 127, 0, 0, 1)
	_, _ = user.Write(binary.BigEndian.AppendUint16(req, uint16(addr.Port)))
	if m := readN(t, user, 2); !bytes.Equal(m, []byte{Version, MethodUserPass}) {
		t.Fatalf("method reply % x", m)
	}
	if a := readN(t, user, 2); !bytes.Equal(a, []byte{userPassVersion, 0}) {
		t.Fatalf("auth reply % x", a)
	}
	if rep, _ := readReply(t, user); rep != RepSucceeded {
		t.Fatalf("reply %d", rep)
	}

	bad, _ := session(t, s)
	_, _ = bad.Write(auth("alice", "hunter2"))
	readN(t, bad, 2)
	if a := readN(t, bad, 2); a[0] != userPassVersion || a[1] == 0 {
		t.Fatalf("auth reply % x", a)
	}
	expectEOF(t, bad)

	noauth, _ := session(t, s)
	_, _ = noauth.Write([]byte{Version, 1, MethodNoAuth})
	if m := readN(t, noauth, 2); m[1] != MethodNoAcceptable {
		t.Fatalf("method reply % x", m)
	}
}

func TestHandshakeTimeout(t *testing.T) {
	s := &Server{HandshakeTimeout: 100 * time.Millisecond}
	user, _ := session(t, s)
	_, _ = user.Write([]byte{Version, 1, MethodNoAuth})
	readN(t, user, 2)
	expectEOF(t, user)
}

func TestHalfCloseAfterConnect(t *testing.T) {
	addr := echo(t)
	s := &Server{}
	sc := s.Serve(context.Background(), nil)
	defer sc.Close()
	req := []byte{Version, 1, MethodNoAuth, Version, CmdConnect, 0, AtypIPv4, 127, 0, 0, 1}
	req = binary.BigEndian.AppendUint16(req, uint16(addr.Port))
	_, _ = sc.Write(append(req, "payload"...))
	// The user ends its input before the target is even connected.
	_ = sc.(interface{ CloseWrite() error }).CloseWrite()
	got, err := io.ReadAll(sc)
	if err != nil {
		t.Fatal(err)
	}
	// method reply (2) + reply (10) + the echo
	if len(got) != 12+7 || string(got[12:]) != "payload" || got[3] != RepSucceeded {
		t.Fatalf("got % x", got)
	}
}

func TestCloseDuringHandshake(t *testing.T) {
	r := &fakeResolver{delay: 5 * time.Second}
	s := &Server{Cache: NewCache(CacheOptions{Resolver: r})}
	sc := s.Serve(context.Background(), nil)
	_, _ = sc.Write(append([]byte{Version, 1, MethodNoAuth}, domainRequest("slow.internal", 80)...))
	done := make(chan error, 1)
	go func() { _, err := io.ReadAll(sc); done <- err }()
	time.Sleep(50 * time.Millisecond)
	sc.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end the session")
	}
	if _, err := sc.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestHappyEyeballsFallback(t *testing.T) {
	addr := echo(t)
	var tried []string
	var mu sync.Mutex
	dial := func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		tried = append(tried, a)
		mu.Unlock()
		if strings.HasPrefix(a, "[") { // every IPv6 address hangs
			<-ctx.Done()
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, a)
	}
	addrs := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1")}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialAddrs(ctx, dial, addrs, uint16(addr.Port))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d := time.Since(start); d < fallbackDelay || d > 2*time.Second {
		t.Fatalf("fallback took %v", d)
	}

	// A primary family that fails at once starts the fallback at once.
	refuse := func(ctx context.Context, network, a string) (net.Conn, error) {
		if strings.HasPrefix(a, "[") {
			return nil, errors.New("unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, a)
	}
	start = time.Now()
	if c, err = dialAddrs(ctx, refuse, addrs, uint16(addr.Port)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d := time.Since(start); d >= fallbackDelay {
		t.Fatalf("fallback after a failed primary took %v", d)
	}
}

func TestCache(t *testing.T) {
	r := &fakeResolver{answers: map[string][]netip.Addr{
		"a.internal": {netip.MustParseAddr("10.0.0.1")},
		"b.internal": {netip.MustParseAddr("::ffff:10.0.0.2")},
		"c.internal": {netip.MustParseAddr("10.0.0.3")},
	}}
	now := time.Unix(1000, 0)
	c := NewCache(CacheOptions{Resolver: r, TTL: time.Minute, NegativeTTL: 5 * time.Second, Size: 2})
	c.now = func() time.Time { return now }
	ctx := context.Background()

	if a, err := c.Lookup(ctx, "a.internal"); err != nil || a[0] != netip.MustParseAddr("10.0.0.1") {
		t.Fatal(a, err)
	}
	if _, _ = c.Lookup(ctx, "A.Internal"); r.count("a.internal") != 1 {
		t.Fatal("a cached answer was looked up again")
	}
	if a, _ := c.Lookup(ctx, "b.internal"); !a[0].Is4() {
		t.Fatalf("a mapped address was not unmapped: %v", a)
	}
	if a, _ := c.Lookup(ctx, "192.0.2.7"); a[0] != netip.MustParseAddr("192.0.2.7") || r.count("192.0.2.7") != 0 {
		t.Fatal("an IP literal was looked up")
	}

	// Size 2: looking up c evicts the least recently used, a.
	_, _ = c.Lookup(ctx, "b.internal")
	_, _ = c.Lookup(ctx, "c.internal")
	if c.Len() != 2 {
		t.Fatalf("len %d", c.Len())
	}
	_, _ = c.Lookup(ctx, "a.internal")
	if r.count("a.internal") != 2 {
		t.Fatal("the least recently used name was not evicted")
	}

	// Expiry.
	now = now.Add(61 * time.Second)
	_, _ = c.Lookup(ctx, "a.internal")
	if r.count("a.internal") != 3 {
		t.Fatal("an expired answer was used")
	}

	// Negative caching.
	for range 3 {
		var dnsErr *net.DNSError
		if _, err := c.Lookup(ctx, "missing.internal"); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("err %v", err)
		}
	}
	if r.count("missing.internal") != 1 {
		t.Fatal("a negative answer was not cached")
	}
	now = now.Add(6 * time.Second)
	_, _ = c.Lookup(ctx, "missing.internal")
	if r.count("missing.internal") != 2 {
		t.Fatal("a negative answer outlived negative_ttl")
	}

	c.Forget("c.internal")
	_, _ = c.Lookup(ctx, "c.internal")
	if r.count("c.internal") != 2 {
		t.Fatal("Forget kept the answer")
	}
}

// Temporary failures are not cached; concurrent lookups share one query,
// and a caller that gives up does not fail the others.
func TestCacheSharesLookups(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	c := NewCache(CacheOptions{Resolver: resolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			<-release
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		}
		return nil, &net.DNSError{Err: "timeout", Name: host, IsTimeout: true}
	})})

	impatient, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 11)
	go func() { _, err := c.Lookup(impatient, "x.internal"); errs <- err }()
	for range 10 {
		go func() { _, err := c.Lookup(context.Background(), "x.internal"); errs <- err }()
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Fatalf("impatient caller: %v", err)
	}
	close(release)
	for range 10 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d lookups for one name", calls.Load())
	}

	c.Forget("x.internal")
	for range 2 {
		if _, err := c.Lookup(context.Background(), "x.internal"); err == nil {
			t.Fatal("expected the timeout")
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("a temporary failure was cached: %d lookups", calls.Load())
	}
}

type resolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return f(ctx, host)
}

func TestReplyCode(t *testing.T) {
	for _, tc := range []struct {
		err error
		rep byte
	}{
		{&net.DNSError{Err: "no such host", IsNotFound: true}, RepHostUnreachable},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, RepConnectionRefused},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, RepNetworkUnreachable},
		{context.DeadlineExceeded, RepHostUnreachable},
		{errors.New("other"), RepGeneralFailure},
	} {
		if got := replyCode(tc.err); got != tc.rep {
			t.Errorf("replyCode(%v) = %d, want %d", tc.err, got, tc.rep)
		}
	}
}
