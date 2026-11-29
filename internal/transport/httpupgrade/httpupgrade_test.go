package httpupgrade

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func listen(t *testing.T, opts ServerOptions) *Listener {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(inner, opts)
	t.Cleanup(func() { l.Close() })
	return l
}

func tcpDial(addr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// The first tunnel bytes ride with the request and must reach the server's
// reader intact, and the server's first bytes must follow the 101.
func TestUpgradeCarriesPipelinedBytes(t *testing.T) {
	l := listen(t, ServerOptions{Options: Options{Path: "/t", Host: "example.com"}})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
			t.Errorf("server read %q, %v", buf, err)
		}
		_, _ = c.Write([]byte("world"))
	}()
	dial := Dialer(tcpDial(l.Addr().String()), Options{Path: "/t", Host: "example.com", Headers: map[string]string{"X-Test": "1"}}, "ignored")
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "world" {
		t.Fatalf("client read %q, %v", buf, err)
	}
}

func TestMismatchGets404(t *testing.T) {
	var rejects []string
	l := listen(t, ServerOptions{Options: Options{Path: "/t"}, OnReject: func(_ net.Addr, r string) { rejects = append(rejects, r) }})
	for _, req := range []string{
		"GET /other HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET /t HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /t HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
	} {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%q: %s", strings.SplitN(req, "\r\n", 2)[0], resp.Status)
		}
		c.Close()
	}
}

func TestFallbackProxiesTheRequest(t *testing.T) {
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		_ = http.Serve(site, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "site:"+r.URL.Path)
		}))
	}()
	l := listen(t, ServerOptions{Options: Options{Path: "/t"}, Fallback: site.Addr().String()})
	resp, err := http.Get("http://" + l.Addr().String() + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "site:/index.html" {
		t.Fatalf("fallback answered %q", b)
	}
}

func TestClientRejectsNonUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		if c == nil {
			return
		}
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	}()
	c, _ := Dialer(tcpDial(ln.Addr().String()), Options{}, "h")(context.Background())
	defer c.Close()
	_, _ = c.Write([]byte("x"))
	if _, err := c.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want a 403 error, got %v", err)
	}
}
