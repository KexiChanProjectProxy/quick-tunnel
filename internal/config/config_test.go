package config

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	ccfg, err := cc.Build(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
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
