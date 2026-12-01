package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/server"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/tcp"
)

// One client process serves two servers that share a configuration: the
// same server key, the same client and the same remote port, each on its
// own address. Losing one server leaves the other working.
func TestMultipleServers(t *testing.T) {
	serverKey, _ := secure.GenerateKeypair()
	clientKey, _ := secure.GenerateKeypair()
	port := freePort(t)
	binds := []string{"127.0.0.1", "127.0.0.2"} // the same port on each
	if ln, err := net.Listen("tcp", binds[1]+":0"); err != nil {
		t.Skipf("no second loopback address (Linux routes all of 127/8): %v", err)
	} else {
		ln.Close()
	}

	type srvState struct {
		srv    *server.Server
		cancel context.CancelFunc
		done   chan struct{}
		once   sync.Once
	}
	var srvs []*srvState
	var cfgs []client.Config
	for i, bind := range binds {
		ln, err := tcp.Listen(context.Background(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := server.New(server.Config{
			Suite:     secure.SuiteAESGCM,
			Static:    serverKey,
			Listeners: []server.Listener{{Listener: ln, Transport: transport.TCP}},
			Clients: []server.ClientAuth{{
				Name: "office", PublicKey: clientKey.Public, Ports: []server.PortRange{{Lo: 1024, Hi: 65535}},
			}},
			ProxyBind:     bind,
			ProbeInterval: time.Second,
			Logger:        logger(),
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		st := &srvState{srv: srv, cancel: cancel, done: make(chan struct{})}
		go func() { defer close(st.done); _ = srv.Serve(ctx) }()
		srvs = append(srvs, st)
		cfgs = append(cfgs, client.Config{
			Name:         fmt.Sprintf("s%d", i),
			Suite:        secure.SuiteAESGCM,
			Static:       clientKey,
			ServerPublic: serverKey.Public,
			Paths:        []client.Path{{Name: "main", Transport: transport.TCP, Dial: tcp.Dialer(ln.Addr().String()), EnsureIdle: 2}},
			Proxies:      []client.Proxy{{Name: "echo", Local: echoServer(t), RemotePort: port}},
			Pool:         client.PoolOptions{PingInterval: time.Second, CheckInterval: time.Second},
			Logger:       logger(),
			RemotePprof:  true,
			ReportStats:  true,
		})
	}
	stop := func(st *srvState) {
		st.once.Do(func() {
			st.cancel()
			<-st.done
		})
	}

	var clients []*client.Client
	for _, cfg := range cfgs {
		cl, err := client.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, cl)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { client.RunAll(ctx, clients); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
		for _, st := range srvs {
			stop(st)
		}
	})

	for i, st := range srvs {
		deadline := time.Now().Add(15 * time.Second)
		for st.srv.PoolStats()["office"].Idle < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("server %d never had idle work connections: %+v", i, st.srv.PoolStats())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if s := clients[i].Stats(); s == nil || s["main"].Total == 0 {
			t.Fatalf("client %d stats: %+v", i, s)
		}
	}
	for i, bind := range binds {
		for j := range 20 {
			if err := echoOnce(fmt.Sprintf("%s:%d", bind, port), randBytes(1+j*331)); err != nil {
				t.Fatalf("server %d, connection %d: %v", i, j, err)
			}
		}
		// The shared in-process pprof server answers through each server.
		admin := httptest.NewServer(srvs[i].srv.AdminHandler(true))
		resp, err := http.Get(admin.URL + "/clients/office/debug/pprof/goroutine?debug=1")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		admin.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("server %d pprof: %s", i, resp.Status)
		}
	}

	stop(srvs[0])
	for j := range 20 {
		if err := echoOnce(fmt.Sprintf("%s:%d", binds[1], port), randBytes(1+j*17)); err != nil {
			t.Fatalf("after server 0 stopped, connection %d: %v", j, err)
		}
	}
}
