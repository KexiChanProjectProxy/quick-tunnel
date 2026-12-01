package server

import (
	"testing"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
)

func TestNewChecksServices(t *testing.T) {
	sk, _ := secure.GenerateKeypair()
	a, _ := secure.GenerateKeypair()
	b, _ := secure.GenerateKeypair()
	cfg := func(svcA, svcB []Service) Config {
		return Config{
			Suite:  secure.SuiteAESGCM,
			Static: sk,
			Clients: []ClientAuth{
				{Name: "a", PublicKey: a.Public, Services: svcA},
				{Name: "b", PublicKey: b.Public, Services: svcB},
			},
		}
	}
	if _, err := New(cfg(
		[]Service{{Name: "ssh", Listen: "0.0.0.0:2222"}},
		[]Service{{Name: "ssh", Listen: "0.0.0.0:2223"}, {Name: "x", Listen: "127.0.0.1:0"}},
	)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{
		"shared listen":  cfg([]Service{{Name: "ssh", Listen: ":2222"}}, []Service{{Name: "web", Listen: ":2222"}}),
		"duplicate name": cfg([]Service{{Name: "ssh", Listen: ":1"}, {Name: "ssh", Listen: ":2"}}, nil),
		"reserved name":  cfg([]Service{{Name: "$pprof", Listen: ":1"}}, nil),
		"no listen":      cfg([]Service{{Name: "ssh"}}, nil),
		"bad listen":     cfg([]Service{{Name: "ssh", Listen: "nope"}}, nil),
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
