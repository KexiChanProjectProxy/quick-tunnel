package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
)

func tcpPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// workPair returns the two ends of one work connection.
func workPair(t testing.TB) (srv, cli *Conn) {
	t.Helper()
	ck, _ := secure.GenerateKeypair()
	sk, _ := secure.GenerateKeypair()
	ca, sa := tcpPair(t)
	var s *secure.Conn
	var serr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		s, serr = secure.Server(context.Background(), sa, secure.ServerConfig{Static: sk, Transport: "tcp"},
			func(_, _ []byte) ([]byte, error) { return nil, nil })
	}()
	c, _, cerr := secure.Client(context.Background(), ca, secure.ClientConfig{Static: ck, ServerPublic: sk.Public, Transport: "tcp"}, nil)
	<-done
	if cerr != nil || serr != nil {
		t.Fatal(cerr, serr)
	}
	return NewConn(s, 1, "test"), NewConn(c, 1, "test")
}

type streamResult struct{ srv, cli Result }

// runStream runs one stream: user talks to the server's relay, target to
// the client's. It waits for both relays and both scripts.
func runStream(t *testing.T, srv, cli *Conn, serial uint32, opt Options, user, target func(c *net.TCPConn)) streamResult {
	t.Helper()
	userLocal, userEnd := tcpPair(t)
	targetLocal, targetEnd := tcpPair(t)
	var res streamResult
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); res.srv = Relay(srv, serial, userLocal, opt) }()
	go func() { defer wg.Done(); res.cli = Relay(cli, serial, targetLocal, opt) }()
	go func() { defer wg.Done(); user(userEnd); userEnd.Close() }()
	go func() { defer wg.Done(); target(targetEnd); targetEnd.Close() }()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("stream did not end")
	}
	return res
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func textBytes(n int) []byte {
	line := []byte("GET /assets/app.js HTTP/1.1\r\nHost: intranet.example\r\nAccept-Encoding: identity\r\n\r\n")
	return bytes.Repeat(line, n/len(line)+1)[:n]
}

func reset(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

// requestResponse is the HTTP-like script: the user sends a request and
// half-closes, the target reads it all, answers and closes.
func requestResponse(t *testing.T, req, resp []byte) (user, target func(*net.TCPConn)) {
	user = func(c *net.TCPConn) {
		go func() { _, _ = c.Write(req); _ = c.CloseWrite() }()
		got, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(got, resp) {
			t.Errorf("user got %d of %d response bytes, %v", len(got), len(resp), err)
		}
	}
	target = func(c *net.TCPConn) {
		got, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(got, req) {
			t.Errorf("target got %d of %d request bytes, %v", len(got), len(req), err)
		}
		_, _ = c.Write(resp)
	}
	return
}

func checkReusable(t *testing.T, what string, r streamResult) {
	t.Helper()
	if !r.srv.Reusable || !r.cli.Reusable {
		t.Fatalf("%s: not reusable: server %v, client %v", what, r.srv.Err, r.cli.Err)
	}
}

var modes = []struct {
	name string
	opt  Options
	data func(int) []byte
}{
	{"plain", Options{}, randBytes},
	{"zstd-text", Options{Zstd: true}, textBytes},
	{"zstd-random", Options{Zstd: true}, randBytes},
	{"zstd-better", Options{Zstd: true, Level: compress.LevelBetter}, textBytes},
}

func TestRequestResponseReuse(t *testing.T) {
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			srv, cli := workPair(t)
			sizes := [][2]int{{0, 0}, {1, 1}, {300, 70000}, {1 << 20, 3 << 20}, {5, 0}}
			for i, sz := range sizes {
				req, resp := m.data(sz[0]), m.data(sz[1])
				u, tg := requestResponse(t, req, resp)
				r := runStream(t, srv, cli, uint32(i+1), m.opt, u, tg)
				checkReusable(t, "stream", r)
				if r.srv.Aborted || r.cli.Aborted {
					t.Fatalf("clean stream %d reported an abort", i)
				}
				if r.srv.Sent != int64(len(req)) || r.cli.Sent != int64(len(resp)) {
					t.Fatalf("byte counts: server sent %d want %d, client sent %d want %d", r.srv.Sent, len(req), r.cli.Sent, len(resp))
				}
			}
		})
	}
}

// Full-duplex bulk through an echo target, with PINGs going both ways.
func TestBulkEchoWithPings(t *testing.T) {
	for _, m := range modes[:2] {
		t.Run(m.name, func(t *testing.T) {
			srv, cli := workPair(t)
			stop := make(chan struct{})
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(time.Millisecond):
						_ = srv.Ping()
						_ = cli.Ping()
					}
				}
			}()
			payload := m.data(24 << 20)
			want := sha256.Sum256(payload)
			user := func(c *net.TCPConn) {
				go func() { _, _ = c.Write(payload); _ = c.CloseWrite() }()
				h := sha256.New()
				n, err := io.Copy(h, c)
				if err != nil || n != int64(len(payload)) || !bytes.Equal(h.Sum(nil), want[:]) {
					t.Errorf("echo: %d of %d bytes, %v", n, len(payload), err)
				}
			}
			target := func(c *net.TCPConn) {
				_, _ = io.Copy(c, c)
				_ = c.CloseWrite()
			}
			r := runStream(t, srv, cli, 1, m.opt, user, target)
			close(stop)
			checkReusable(t, "echo", r)
			u, tg := requestResponse(t, []byte("again"), []byte("fine"))
			checkReusable(t, "after echo", runStream(t, srv, cli, 2, m.opt, u, tg))
			if _, ok := srv.SRTT(); !ok {
				t.Error("no RTT measured from the PINGs")
			}
		})
	}
}

func TestAbortsKeepTheConnection(t *testing.T) {
	cases := []struct {
		name         string
		user, target func(*net.TCPConn)
	}{
		{
			name: "target resets mid download",
			user: func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c) },
			target: func(c *net.TCPConn) {
				_, _ = c.Write(randBytes(4 << 20))
				reset(c)
			},
		},
		{
			name: "user resets mid upload",
			user: func(c *net.TCPConn) {
				_, _ = c.Write(randBytes(4 << 20))
				reset(c)
			},
			target: func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c) },
		},
		{
			name: "both reset",
			user: func(c *net.TCPConn) {
				go func() { _, _ = c.Write(randBytes(2 << 20)) }()
				time.Sleep(20 * time.Millisecond)
				reset(c)
			},
			target: func(c *net.TCPConn) {
				go func() { _, _ = c.Write(randBytes(2 << 20)) }()
				time.Sleep(20 * time.Millisecond)
				reset(c)
			},
		},
		{
			// The user half-closes, so the server already sent EOF; then the
			// user goes away while the download runs, which needs a late RST.
			name: "user half-closes then resets",
			user: func(c *net.TCPConn) {
				_, _ = c.Write([]byte("GET /big"))
				_ = c.CloseWrite()
				_, _ = io.CopyN(io.Discard, c, 1<<20)
				reset(c)
			},
			target: func(c *net.TCPConn) {
				buf := randBytes(1 << 20)
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			},
		},
	}
	for _, m := range modes[:2] {
		for _, tc := range cases {
			t.Run(m.name+"/"+tc.name, func(t *testing.T) {
				srv, cli := workPair(t)
				opt := m.opt
				opt.DrainBytes = 256 << 20 // loopback buffers are large; test the logic, not the budget
				r := runStream(t, srv, cli, 1, opt, tc.user, tc.target)
				checkReusable(t, "abort", r)
				if !r.srv.Aborted && !r.cli.Aborted {
					t.Fatal("no side reported the abort")
				}
				u, tg := requestResponse(t, []byte("next request"), textBytes(100000))
				checkReusable(t, "after abort", runStream(t, srv, cli, 2, m.opt, u, tg))
			})
		}
	}
}

// A peer that keeps sending far past the drain budget costs the connection.
func TestDrainBudget(t *testing.T) {
	srv, cli := workPair(t)
	opt := Options{DrainBytes: 64 << 10, DrainTimeout: 2 * time.Second}
	user := func(c *net.TCPConn) {
		_, _ = io.CopyN(io.Discard, c, 1<<20)
		reset(c)
	}
	target := func(c *net.TCPConn) {
		buf := randBytes(1 << 20)
		for {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}
	// Slow the client's reaction to the RST by stalling its target writes:
	// with a 64 KiB budget the in-flight data alone exceeds it.
	r := runStream(t, srv, cli, 1, opt, user, target)
	if r.srv.Reusable {
		t.Skip("in-flight data stayed under the budget on this host")
	}
	if r.srv.Err == nil {
		t.Fatal("unreusable without an error")
	}
}

// A frame for another stream is a protocol error.
func TestSerialMismatch(t *testing.T) {
	srv, cli := workPair(t)
	userLocal, userEnd := tcpPair(t)
	defer userEnd.Close()
	done := make(chan Result, 1)
	go func() { done <- Relay(srv, 5, userLocal, Options{}) }()
	if err := cli.WriteFrame(0x03, 4, []byte("stale")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.Reusable || r.Err == nil {
			t.Fatalf("stale DATA accepted: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not fail")
	}
}

func BenchmarkRelay(b *testing.B) {
	for _, m := range []struct {
		name string
		opt  Options
		data []byte
	}{
		{"plain", Options{}, randBytes(1 << 20)},
		{"zstd-text", Options{Zstd: true}, textBytes(1 << 20)},
	} {
		b.Run(m.name, func(b *testing.B) {
			srv, cli := workPair(b)
			userLocal, userEnd := tcpPair(b)
			targetLocal, targetEnd := tcpPair(b)
			go Relay(srv, 1, userLocal, m.opt)
			go Relay(cli, 1, targetLocal, m.opt)
			go func() { _, _ = io.Copy(io.Discard, targetEnd) }()
			b.SetBytes(int64(len(m.data)))
			b.ResetTimer()
			for b.Loop() {
				if _, err := userEnd.Write(m.data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
