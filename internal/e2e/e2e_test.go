// Package e2e runs a server and a client in one process over loopback.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/server"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/httpupgrade"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/tcp"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/tlswrap"
)

func logger() *slog.Logger {
	level := slog.LevelWarn
	if os.Getenv("QT_DEBUG") != "" {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// echoServer echoes every connection and half-closes after the input ends.
func echoServer(t *testing.T) string {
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
	return ln.Addr().String()
}

type tunnel struct {
	srv       *server.Server
	cli       *client.Client
	serverKey secure.Keypair
	clientKey secure.Keypair
	srvCancel context.CancelFunc
	cliCancel context.CancelFunc
	srvDone   chan struct{}
	cliDone   chan struct{}
	ports     map[string]int
	// listenAddr is the server's tunnel listener.
	listenAddr string
}

type setup struct {
	transport  string
	tls        bool
	proxies    []client.Proxy // the server listens for each on a free port
	pool       client.PoolOptions
	ensureIdle int
	pprof      bool
	listenAddr string
	// unserved names proxies the server has no service for.
	unserved []string
}

func (s *setup) defaults() {
	if s.transport == "" {
		s.transport = transport.TCP
	}
	if s.ensureIdle == 0 {
		s.ensureIdle = 2
	}
	if s.pool.PingInterval == 0 {
		s.pool.PingInterval = time.Second
	}
	if s.pool.CheckInterval == 0 {
		s.pool.CheckInterval = time.Second
	}
}

func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	kb, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

func startServer(t *testing.T, tn *tunnel, s setup) string {
	t.Helper()
	addr := s.listenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	for i := 0; i < 50; i++ { // the address may still be in use after a restart
		if ln, err = tcp.Listen(context.Background(), addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if s.tls {
		cert, key := selfSigned(t)
		if ln, err = tlswrap.Listener(ln, tlswrap.ServerOptions{CertFile: cert, KeyFile: key}); err != nil {
			t.Fatal(err)
		}
	}
	if s.transport == transport.HTTPUpgrade {
		ln = httpupgrade.NewListener(ln, httpupgrade.ServerOptions{Options: httpupgrade.Options{Path: "/tunnel"}})
	}
	var services []server.Service
	for name, port := range tn.ports {
		services = append(services, server.Service{Name: name, Listen: fmt.Sprintf("127.0.0.1:%d", port)})
	}
	srv, err := server.New(server.Config{
		Suite:     secure.SuiteAESGCM,
		Static:    tn.serverKey,
		Listeners: []server.Listener{{Listener: ln, Transport: s.transport}},
		Clients: []server.ClientAuth{{
			Name: "office", PublicKey: tn.clientKey.Public, Services: services,
		}},
		ProbeInterval: time.Second,
		Logger:        logger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tn.srv, tn.srvCancel, tn.srvDone = srv, cancel, make(chan struct{})
	go func() { defer close(tn.srvDone); _ = srv.Serve(ctx) }()
	tn.listenAddr = ln.Addr().String()
	return tn.listenAddr
}

func (tn *tunnel) stopServer() {
	tn.srvCancel()
	<-tn.srvDone
}

func newTunnel(t *testing.T, s setup) *tunnel {
	t.Helper()
	s.defaults()
	tn := &tunnel{ports: map[string]int{}}
	tn.serverKey, _ = secure.GenerateKeypair()
	tn.clientKey, _ = secure.GenerateKeypair()
	for _, p := range s.proxies {
		if !slices.Contains(s.unserved, p.Name) {
			tn.ports[p.Name] = freePort(t)
		}
	}
	addr := startServer(t, tn, s)

	dial := tcp.Dialer(addr)
	if s.tls {
		var err error
		if dial, err = tlswrap.Dialer(dial, tlswrap.ClientOptions{ServerName: "localhost", Insecure: true}); err != nil {
			t.Fatal(err)
		}
	}
	if s.transport == transport.HTTPUpgrade {
		dial = httpupgrade.Dialer(dial, httpupgrade.Options{Path: "/tunnel"}, "localhost")
	}
	cli, err := client.New(client.Config{
		Suite:        secure.SuiteAESGCM,
		Static:       tn.clientKey,
		ServerPublic: tn.serverKey.Public,
		Paths:        []client.Path{{Name: "main", Transport: s.transport, Dial: dial, EnsureIdle: s.ensureIdle}},
		Proxies:      s.proxies,
		Pool:         s.pool,
		Logger:       logger(),
		RemotePprof:  s.pprof,
		ReportStats:  true,
		Version:      "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tn.cli, tn.cliCancel, tn.cliDone = cli, cancel, make(chan struct{})
	go func() { defer close(tn.cliDone); _ = cli.Run(ctx) }()
	t.Cleanup(func() {
		tn.cliCancel()
		<-tn.cliDone
		tn.stopServer()
	})
	tn.waitIdle(t, s.ensureIdle)
	return tn
}

// waitIdle waits until the server holds n idle work connections.
func (tn *tunnel) waitIdle(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := tn.srv.PoolStats()["office"]; ok && st.Idle >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server never had %d idle work connections: %+v", n, tn.srv.PoolStats())
}

func (tn *tunnel) addr(name string) string {
	return fmt.Sprintf("127.0.0.1:%d", tn.ports[name])
}

// echoOnce sends payload through the proxy and checks the echo.
func echoOnce(addr string, payload []byte) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	go func() {
		_, _ = c.Write(payload)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo returned %d of %d bytes", len(got), len(payload))
	}
	return nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func TestEchoReusesConnections(t *testing.T) {
	tn := newTunnel(t, setup{proxies: []client.Proxy{{Name: "echo", Local: echoServer(t)}}})
	reused := metrics.ConnsReused.Load()
	for i := range 300 {
		if err := echoOnce(tn.addr("echo"), randBytes(1+i*97)); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if got := metrics.ConnsReused.Load() - reused; got < 250 {
		t.Fatalf("only %d of 300 streams reused a connection", got)
	}
	if st := tn.srv.PoolStats()["office"]; st.Total > 8 {
		t.Fatalf("sequential connections used %d work connections", st.Total)
	}
}

// A burst far over the idle pool is served through NEED_CONNS.
func TestBurst(t *testing.T) {
	tn := newTunnel(t, setup{
		proxies:    []client.Proxy{{Name: "echo", Local: echoServer(t), Zstd: true}},
		ensureIdle: 2,
	})
	need := metrics.NeedConnsSent.Load()
	var wg sync.WaitGroup
	var failed atomic.Int64
	for i := range 300 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := echoOnce(tn.addr("echo"), bytes.Repeat([]byte{byte(i)}, 64<<10)); err != nil {
				failed.Add(1)
				t.Log(err)
			}
		}()
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.Fatalf("%d of 300 connections failed", failed.Load())
	}
	if metrics.NeedConnsSent.Load() == need {
		t.Fatal("the burst never asked for connections")
	}
}

// HTTP with keep-alive through the tunnel, including a handler that answers
// before reading a large body, which makes the target reset the stream.
func TestHTTP(t *testing.T) {
	big := randBytes(4 << 20)
	sum := sha256.Sum256(big)
	mux := http.NewServeMux()
	mux.HandleFunc("/hash", func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		_, _ = io.Copy(h, r.Body)
		fmt.Fprintf(w, "%x", h.Sum(nil))
	})
	mux.HandleFunc("/reject", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(big) })
	target := httptest.NewServer(mux)
	defer target.Close()
	for _, zstd := range []bool{false, true} {
		t.Run(fmt.Sprintf("zstd=%v", zstd), func(t *testing.T) {
			tn := newTunnel(t, setup{proxies: []client.Proxy{{
				Name: "web", Local: strings.TrimPrefix(target.URL, "http://"), Zstd: zstd, ZstdLevel: compress.LevelFastest,
			}}})
			base := "http://" + tn.addr("web")
			hc := &http.Client{Timeout: 30 * time.Second}
			for i := range 60 {
				switch i % 3 {
				case 0:
					resp, err := hc.Post(base+"/hash", "application/octet-stream", bytes.NewReader(big))
					if err != nil {
						t.Fatal(err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if string(b) != fmt.Sprintf("%x", sum) {
						t.Fatalf("hash mismatch: %s", b)
					}
				case 1:
					resp, err := hc.Post(base+"/reject", "application/octet-stream", bytes.NewReader(big))
					if err == nil {
						if resp.StatusCode != http.StatusRequestEntityTooLarge {
							t.Fatalf("reject: %s", resp.Status)
						}
						resp.Body.Close()
					}
					// An error is acceptable: the target may reset before
					// the response is read, as it would without a tunnel.
				case 2:
					resp, err := hc.Get(base + "/big")
					if err != nil {
						t.Fatal(err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if !bytes.Equal(b, big) {
						t.Fatalf("download: %d of %d bytes", len(b), len(big))
					}
				}
			}
		})
	}
}

func TestHTTPUpgradeOverTLS(t *testing.T) {
	tn := newTunnel(t, setup{
		transport: transport.HTTPUpgrade,
		tls:       true,
		proxies:   []client.Proxy{{Name: "echo", Local: echoServer(t), Zstd: true}},
	})
	for i := range 50 {
		if err := echoOnce(tn.addr("echo"), bytes.Repeat([]byte("compressible "), 1000+i)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReconnectAfterServerRestart(t *testing.T) {
	addrHolder := freePort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", addrHolder)
	s := setup{proxies: []client.Proxy{{Name: "echo", Local: echoServer(t)}}, listenAddr: listen}
	tn := newTunnel(t, s)
	if err := echoOnce(tn.addr("echo"), []byte("before")); err != nil {
		t.Fatal(err)
	}
	tn.stopServer()
	s.defaults()
	startServer(t, tn, s)
	tn.waitIdle(t, 1)
	if err := echoOnce(tn.addr("echo"), []byte("after")); err != nil {
		t.Fatal(err)
	}
}

// The server, not the client, decides where a proxy listens, and refuses a
// proxy it has no service for.
func TestServerDecidesListenAddress(t *testing.T) {
	tn := newTunnel(t, setup{
		proxies: []client.Proxy{
			{Name: "echo", Local: echoServer(t)},
			{Name: "ghost", Local: echoServer(t)},
		},
		unserved: []string{"ghost"},
	})
	if err := echoOnce(tn.addr("echo"), []byte("served")); err != nil {
		t.Fatal(err)
	}
	if n := len(tn.srv.ProxyAddrs("office")); n != 1 {
		t.Fatalf("server listens for %d proxies, want 1: %v", n, tn.srv.ProxyAddrs("office"))
	}
	if got, want := tn.srv.ProxyAddrs("office")["echo"], tn.addr("echo"); got != want {
		t.Fatalf("echo listens on %q, want %q", got, want)
	}
}

func TestUnknownClientIsRefused(t *testing.T) {
	tn := newTunnel(t, setup{proxies: []client.Proxy{{Name: "echo", Local: echoServer(t)}}})
	stranger, _ := secure.GenerateKeypair()
	before := metrics.HandshakeFailed.Load()
	cli, err := client.New(client.Config{
		Static: stranger, ServerPublic: tn.serverKey.Public,
		Paths:  []client.Path{{Name: "x", Transport: transport.TCP, Dial: tcp.Dialer(tn.listenAddr)}},
		Logger: logger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = cli.Run(ctx)
	if cli.Stats() != nil {
		t.Fatal("an unknown client got a session")
	}
	if metrics.HandshakeFailed.Load() == before {
		t.Fatal("no handshake failure recorded")
	}
}

func TestRemotePprof(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			tn := newTunnel(t, setup{proxies: []client.Proxy{{Name: "echo", Local: echoServer(t)}}, pprof: enabled})
			admin := httptest.NewServer(tn.srv.AdminHandler(true))
			defer admin.Close()
			for range 3 {
				resp, err := http.Get(admin.URL + "/clients/office/debug/pprof/goroutine?debug=1")
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if enabled {
					if resp.StatusCode != 200 || !bytes.Contains(body, []byte("goroutine profile")) {
						t.Fatalf("pprof through the tunnel: %s %.200s", resp.Status, body)
					}
				} else if resp.StatusCode == 200 {
					t.Fatal("pprof served by a client that did not enable it")
				}
			}
			resp, err := http.Get(admin.URL + "/clients/nobody/debug/pprof/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("unknown client: %s", resp.Status)
			}
			// The work connections went back to the pool.
			tn.waitIdle(t, 2)
		})
	}
}
