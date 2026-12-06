package config

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
)

// The example files parse and build once their placeholder keys are set.
func TestExamples(t *testing.T) {
	sk, _ := secure.GenerateKeypair()
	ck, _ := secure.GenerateKeypair()
	keys := strings.NewReplacer(
		"SERVER_PRIVATE_KEY", secure.EncodeKey(sk.Private),
		"SERVER_PUBLIC_KEY", secure.EncodeKey(sk.Public),
		"CLIENT_PRIVATE_KEY", secure.EncodeKey(ck.Private),
		"CLIENT_PUBLIC_KEY", secure.EncodeKey(ck.Public),
		"0.0.0.0:7000", "127.0.0.1:0",
		"0.0.0.0:8443", "127.0.0.1:0",
	)
	dir := t.TempDir()
	write := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(keys.Replace(string(b))), 0o600)
		return p
	}

	sc, err := LoadServer(write("server.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Clients) != 1 || len(sc.Clients[0].Services) != 2 || sc.Clients[0].Services[1].Listen != "127.0.0.1:10080" {
		t.Fatalf("clients: %+v", sc.Clients)
	}
	sc.Listen[1].TLS = nil // the example certificate files do not exist here
	cfg, err := sc.Build(context.Background(), slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range cfg.Listeners {
		l.Close()
	}

	cc, err := LoadClient(write("client.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ccfgs, err := cc.Build(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(ccfgs) != 1 || ccfgs[0].Name != "" {
		t.Fatalf("servers: %+v", ccfgs)
	}
	ccfg := ccfgs[0]
	if len(ccfg.Paths) != 2 || ccfg.Paths[0].EnsureIdle != 8 || ccfg.Paths[1].Transport != "httpupgrade" {
		t.Fatalf("paths: %+v", ccfg.Paths)
	}
	if p := ccfg.Proxies[1]; !p.Zstd || p.ZstdLevel != compress.LevelFastest || ccfg.Proxies[0].Zstd {
		t.Fatalf("proxies: %+v", ccfg.Proxies)
	}
}

func TestUnknownFieldsAreErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(p, []byte("noise: {}\npaths: []\nensure_idle: 3\n"), 0o600)
	if _, err := LoadClient(p); err == nil {
		t.Fatal("a misplaced field was accepted")
	}
}

func TestMultipleServers(t *testing.T) {
	sk, _ := secure.GenerateKeypair()
	ck, _ := secure.GenerateKeypair()
	head := "noise:\n  private_key: " + secure.EncodeKey(ck.Private) +
		"\n  server_public_key: " + secure.EncodeKey(sk.Public) +
		"\nproxies:\n  - {name: ssh, local: 127.0.0.1:22}\n"
	load := func(body string) ([]client.Config, error) {
		p := filepath.Join(t.TempDir(), "c.yaml")
		_ = os.WriteFile(p, []byte(head+body), 0o600)
		c, err := LoadClient(p)
		if err != nil {
			return nil, err
		}
		return c.Build(slog.Default())
	}

	cfgs, err := load(`servers:
  - name: hk
    paths: [{addr: hk.example.com:7000}, {name: cdn, transport: httpupgrade, addr: cdn.example.com:443}]
  - name: jp
    paths: [{addr: jp.example.com:7000, ensure_idle: 1}]
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgs) != 2 || cfgs[0].Name != "hk" || cfgs[1].Name != "jp" ||
		len(cfgs[0].Paths) != 2 || len(cfgs[1].Paths) != 1 || cfgs[1].Paths[0].EnsureIdle != 1 {
		t.Fatalf("servers: %+v", cfgs)
	}
	for _, c := range cfgs {
		if len(c.Proxies) != 1 || c.Proxies[0].Name != "ssh" || string(c.ServerPublic) != string(sk.Public) {
			t.Fatalf("server %q: %+v", c.Name, c)
		}
	}

	for name, body := range map[string]string{
		"paths and servers": "paths: [{addr: a:1}]\nservers: [{name: x, paths: [{addr: b:1}]}]\n",
		"no name":           "servers: [{paths: [{addr: b:1}]}]\n",
		"duplicate name":    "servers: [{name: x, paths: [{addr: a:1}]}, {name: x, paths: [{addr: b:1}]}]\n",
		"no paths":          "servers: [{name: x}]\n",
		"bad path":          "servers: [{name: x, paths: [{addr: nope}]}]\n",
	} {
		if _, err := load(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServerServices(t *testing.T) {
	sk, _ := secure.GenerateKeypair()
	ck, _ := secure.GenerateKeypair()
	head := "noise: {private_key: " + secure.EncodeKey(sk.Private) + "}\nlisten: [{addr: 127.0.0.1:0}]\n"
	client := "clients:\n  - name: office\n    public_key: " + secure.EncodeKey(ck.Public) + "\n"
	build := func(body string) error {
		p := filepath.Join(t.TempDir(), "s.yaml")
		_ = os.WriteFile(p, []byte(head+body), 0o600)
		c, err := LoadServer(p)
		if err != nil {
			return err
		}
		cfg, err := c.Build(context.Background(), slog.Default())
		for _, l := range cfg.Listeners {
			l.Close()
		}
		return err
	}
	if err := build(client + "    services: [{name: ssh, listen: 0.0.0.0:2222}]\n"); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"allowed_ports": client + "    allowed_ports: [2222]\n",
		"proxy_bind":    client + "proxy_bind: 0.0.0.0\n",
		"no listen":     client + "    services: [{name: ssh}]\n",
		"no name":       client + "    services: [{listen: 0.0.0.0:2222}]\n",
		"bad listen":    client + "    services: [{name: ssh, listen: nope}]\n",
	} {
		if err := build(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRemoteWrite(t *testing.T) {
	build := func(body string) (int, error) {
		p := filepath.Join(t.TempDir(), "s.yaml")
		_ = os.WriteFile(p, []byte(body), 0o600)
		c, err := LoadServer(p)
		if err != nil {
			return 0, err
		}
		ws, err := c.BuildRemoteWriters(slog.Default(), prometheus.NewRegistry(), "qt/test")
		return len(ws), err
	}
	n, err := build(`remote_write:
  - url: http://127.0.0.1:9090/api/v1/write
  - name: vm
    url: https://vm.example.com/api/v1/write
    interval: 30s
    timeout: 5s
    labels: {job: tunnel, instance: "", env: prod}
    headers: {X-Scope-OrgID: t1}
    basic_auth: {username: u, password_file: /run/secrets/pw}
    tls: {server_name: vm.internal, insecure: true}
`)
	if err != nil || n != 2 {
		t.Fatalf("%d writers, %v", n, err)
	}
	for name, body := range map[string]string{
		"no url":         "remote_write: [{interval: 1s}]\n",
		"bad scheme":     "remote_write: [{url: 'ftp://x/'}]\n",
		"same name":      "remote_write: [{url: 'http://a/w'}, {url: 'http://a/w'}]\n",
		"two auths":      "remote_write: [{url: 'http://a/w', bearer_token: t, basic_auth: {username: u}}]\n",
		"no username":    "remote_write: [{url: 'http://a/w', basic_auth: {password: p}}]\n",
		"bad label":      "remote_write: [{url: 'http://a/w', labels: {a-b: c}}]\n",
		"cert sans key":  "remote_write: [{url: 'http://a/w', tls: {cert: /x}}]\n",
		"unknown field":  "remote_write: [{url: 'http://a/w', interva: 1s}]\n",
		"negative every": "remote_write: [{url: 'http://a/w', interval: -1s}]\n",
	} {
		if _, err := build(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
