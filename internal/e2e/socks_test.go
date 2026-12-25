package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/socks5"
)

// mapResolver resolves names from a map, as a private network's DNS would.
type mapResolver map[string]string

func (m mapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ip, ok := m[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// A socks5h proxy reaches services by names only the client resolves, and
// its work connections are reused across sessions, refused ones included.
func TestSocks5h(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.Path)
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
	cache := socks5.NewCache(socks5.CacheOptions{Resolver: mapResolver{"web.internal": "127.0.0.1"}})

	for _, tc := range []struct {
		name  string
		users map[string]string
		zstd  bool
	}{
		{"noauth", nil, false},
		{"userpass+zstd", map[string]string{"alice": "secret"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tn := newTunnel(t, setup{proxies: []client.Proxy{{
				Name: "lan", Socks: &socks5.Server{Users: tc.users, Cache: cache},
				Zstd: tc.zstd, ZstdLevel: compress.LevelFastest,
			}}})
			pu := &url.URL{Scheme: "socks5h", Host: tn.addr("lan")}
			if tc.users != nil {
				pu.User = url.UserPassword("alice", "secret")
			}
			hc := &http.Client{
				Timeout:   10 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
			}
			reused := metrics.ConnsReused.Load()
			for i := range 30 {
				resp, err := hc.Get(fmt.Sprintf("http://web.internal:%s/%d", port, i))
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if want := fmt.Sprintf("host=web.internal:%s path=/%d", port, i); string(body) != want {
					t.Fatalf("got %q, want %q", body, want)
				}
				// A name the client cannot resolve is refused, and the
				// stream still ends cleanly.
				if _, err := hc.Get("http://nowhere.internal/"); err == nil ||
					!strings.Contains(err.Error(), "host unreachable") {
					t.Fatalf("unresolvable name: %v", err)
				}
			}
			if got := metrics.ConnsReused.Load() - reused; got < 50 {
				t.Fatalf("only %d of 60 streams reused a connection", got)
			}
			if tc.users != nil {
				pu.User = url.UserPassword("alice", "wrong")
				if _, err := hc.Get("http://web.internal:" + port + "/"); err == nil {
					t.Fatal("a wrong password was accepted")
				}
			}
		})
	}
}
