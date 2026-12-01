package config

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if len(sc.Clients) != 1 || len(sc.Clients[0].AllowedPorts) != 2 || sc.Clients[0].AllowedPorts[1].Hi != 10100 {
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
		"\nproxies:\n  - {name: ssh, local: 127.0.0.1:22, remote_port: 2222}\n"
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
		if len(c.Proxies) != 1 || c.Proxies[0].RemotePort != 2222 || string(c.ServerPublic) != string(sk.Public) {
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
