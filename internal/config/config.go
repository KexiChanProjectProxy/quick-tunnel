// Package config reads the YAML configuration files and builds the server
// and client configurations from them.
package config

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/server"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/httpupgrade"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/tcp"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport/tlswrap"
)

// Noise holds the keys of one end.
type Noise struct {
	PrivateKey      string       `yaml:"private_key"`
	ServerPublicKey string       `yaml:"server_public_key"` // client only
	Cipher          secure.Suite `yaml:"cipher"`
}

// StreamOptions bound the drain after an abort.
type StreamOptions struct {
	DrainTimeout time.Duration `yaml:"drain_timeout"`
	DrainBytes   int64         `yaml:"drain_bytes"`
}

func (s StreamOptions) build() stream.Options {
	return stream.Options{DrainTimeout: s.DrainTimeout, DrainBytes: s.DrainBytes}
}

// Observability configures logs and the metrics endpoint.
type Observability struct {
	LogLevel string `yaml:"log_level"`
	LogJSON  bool   `yaml:"log_json"`
	Metrics  string `yaml:"metrics"`
	Pprof    bool   `yaml:"pprof"`
}

// Logger builds the configured logger.
func (o Observability) Logger() (*slog.Logger, error) {
	var level slog.Level
	if o.LogLevel != "" {
		if err := level.UnmarshalText([]byte(o.LogLevel)); err != nil {
			return nil, fmt.Errorf("log_level: %w", err)
		}
	}
	opts := &slog.HandlerOptions{Level: level}
	if o.LogJSON {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
}

// StartMetrics serves metrics when an address is configured, with the
// routes of extra, when not nil, mounted next to them.
func (o Observability) StartMetrics(log *slog.Logger, extra http.Handler) error {
	if o.Metrics == "" {
		return nil
	}
	ln, err := net.Listen("tcp", o.Metrics)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/", metrics.Handler(o.Pprof))
		if extra != nil {
			mux.Handle("/clients", extra)
			mux.Handle("/clients/", extra)
		}
		srv := &httpServer{handler: mux}
		if err := srv.serve(ln); err != nil {
			log.Error("metrics server stopped", "err", err)
		}
	}()
	log.Info("metrics listening", "addr", ln.Addr().String(), "pprof", o.Pprof)
	return nil
}

func readYAML(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func keypair(private string) (secure.Keypair, error) {
	b, err := secure.DecodeKey(private)
	if err != nil {
		return secure.Keypair{}, fmt.Errorf("private_key: %w", err)
	}
	return secure.KeypairFromPrivate(b)
}

// ---- server ----

// Server is the server configuration file.
type Server struct {
	Observability `yaml:",inline"`
	Noise         Noise          `yaml:"noise"`
	Listen        []ListenSpec   `yaml:"listen"`
	Clients       []ClientSpec   `yaml:"clients"`
	ProxyBind     string         `yaml:"proxy_bind"`
	Pool          ServerPoolSpec `yaml:"pool"`
	Stream        StreamOptions  `yaml:"stream"`
	MaxClockSkew  *time.Duration `yaml:"max_clock_skew"`
}

// ListenSpec is one transport listener.
type ListenSpec struct {
	Transport string            `yaml:"transport"`
	Addr      string            `yaml:"addr"`
	Path      string            `yaml:"path"`
	Host      string            `yaml:"host"`
	Fallback  string            `yaml:"fallback"`
	TLS       *ServerTLS        `yaml:"tls"`
}

// ServerTLS names the certificate files.
type ServerTLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// ClientSpec is one authorized client.
type ClientSpec struct {
	Name         string      `yaml:"name"`
	PublicKey    string      `yaml:"public_key"`
	AllowedPorts []PortRange `yaml:"allowed_ports"`
	MaxConns     int         `yaml:"max_conns"`
}

// ServerPoolSpec tunes the server side of the pool.
type ServerPoolSpec struct {
	OpenTimeout    time.Duration `yaml:"open_timeout"`
	OpenAckTimeout time.Duration `yaml:"open_ack_timeout"`
	ProbeInterval  time.Duration `yaml:"probe_interval"`
}

// PortRange is a port or "lo-hi" in YAML.
type PortRange server.PortRange

func (p *PortRange) UnmarshalYAML(n *yaml.Node) error {
	s := strings.TrimSpace(n.Value)
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		hi = lo
	}
	l, err1 := strconv.Atoi(strings.TrimSpace(lo))
	h, err2 := strconv.Atoi(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
		return fmt.Errorf("line %d: bad port range %q", n.Line, s)
	}
	*p = PortRange{Lo: l, Hi: h}
	return nil
}

// LoadServer reads a server configuration file.
func LoadServer(path string) (*Server, error) {
	var c Server
	if err := readYAML(path, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Build opens the listeners and returns the server configuration.
func (c *Server) Build(ctx context.Context, log *slog.Logger) (server.Config, error) {
	var cfg server.Config
	kp, err := keypair(c.Noise.PrivateKey)
	if err != nil {
		return cfg, err
	}
	cfg = server.Config{
		Suite:          c.Noise.Cipher,
		Static:         kp,
		ProxyBind:      c.ProxyBind,
		OpenTimeout:    c.Pool.OpenTimeout,
		OpenAckTimeout: c.Pool.OpenAckTimeout,
		ProbeInterval:  c.Pool.ProbeInterval,
		MaxClockSkew:   server.DefaultMaxClockSkew,
		Stream:         c.Stream.build(),
		Logger:         log,
	}
	if c.MaxClockSkew != nil {
		cfg.MaxClockSkew = *c.MaxClockSkew
	}
	for i, cl := range c.Clients {
		pub, err := secure.DecodeKey(cl.PublicKey)
		if err != nil {
			return cfg, fmt.Errorf("clients[%d] %q: public_key: %w", i, cl.Name, err)
		}
		auth := server.ClientAuth{Name: cl.Name, PublicKey: pub, MaxConns: cl.MaxConns}
		for _, r := range cl.AllowedPorts {
			auth.Ports = append(auth.Ports, server.PortRange(r))
		}
		cfg.Clients = append(cfg.Clients, auth)
	}
	if len(c.Listen) == 0 {
		return cfg, errors.New("listen: no listeners")
	}
	for i, l := range c.Listen {
		ln, name, err := buildListener(ctx, l)
		if err != nil {
			for _, prev := range cfg.Listeners {
				_ = prev.Close()
			}
			return cfg, fmt.Errorf("listen[%d] %s: %w", i, l.Addr, err)
		}
		cfg.Listeners = append(cfg.Listeners, server.Listener{Listener: ln, Transport: name})
		log.Info("listening", "transport", name, "addr", ln.Addr().String(), "tls", l.TLS != nil)
	}
	return cfg, nil
}

func buildListener(ctx context.Context, l ListenSpec) (net.Listener, string, error) {
	ln, err := tcp.Listen(ctx, l.Addr)
	if err != nil {
		return nil, "", err
	}
	if l.TLS != nil {
		if ln, err = tlswrap.Listener(ln, tlswrap.ServerOptions{CertFile: l.TLS.Cert, KeyFile: l.TLS.Key}); err != nil {
			return nil, "", err
		}
	}
	switch l.Transport {
	case "", transport.TCP:
		return ln, transport.TCP, nil
	case transport.HTTPUpgrade:
		return httpupgrade.NewListener(ln, httpupgrade.ServerOptions{
			Options:  httpupgrade.Options{Path: l.Path, Host: l.Host},
			Fallback: l.Fallback,
			OnReject: func(net.Addr, string) { metrics.HTTPUpgradeRejects.Inc() },
		}), transport.HTTPUpgrade, nil
	default:
		_ = ln.Close()
		return nil, "", fmt.Errorf("unknown transport %q (want tcp or httpupgrade)", l.Transport)
	}
}

// ---- client ----

// Client is the client configuration file.
type Client struct {
	Observability `yaml:",inline"`
	Noise         Noise          `yaml:"noise"`
	Paths         []PathSpec     `yaml:"paths"`
	Pool          ClientPoolSpec `yaml:"pool"`
	Proxies       []ProxySpec    `yaml:"proxies"`
	Stream        StreamOptions  `yaml:"stream"`
	// RemotePprof lets the server read this client's pprof handlers.
	RemotePprof bool `yaml:"remote_pprof"`
}

// PathSpec is one way to reach the server.
type PathSpec struct {
	Name       string            `yaml:"name"`
	Transport  string            `yaml:"transport"`
	Addr       string            `yaml:"addr"`
	Path       string            `yaml:"path"`
	Host       string            `yaml:"host"`
	Headers    map[string]string `yaml:"headers"`
	TLS        *ClientTLS        `yaml:"tls"`
	EnsureIdle *int              `yaml:"ensure_idle"`
}

// ClientTLS configures TLS to the server or the CDN in front of it.
type ClientTLS struct {
	ServerName string `yaml:"server_name"`
	Insecure   bool   `yaml:"insecure"`
	CA         string `yaml:"ca"`
}

// ClientPoolSpec tunes the work connection pools.
type ClientPoolSpec struct {
	MinIdle        int           `yaml:"min_idle"`
	CreateRate     int           `yaml:"ensure_idle_create_rate"`
	CheckInterval  time.Duration `yaml:"idle_check_interval"`
	IdleTimeout    time.Duration `yaml:"idle_timeout"`
	MaxLifetime    time.Duration `yaml:"max_lifetime"`
	LifetimeJitter time.Duration `yaml:"lifetime_jitter"`
	PingInterval   time.Duration `yaml:"ping_interval"`
	MaxConns       int           `yaml:"max_conns"`
	DisableReuse   bool          `yaml:"disable_reuse"`
}

// ProxySpec is one exposed local service.
type ProxySpec struct {
	Name        string        `yaml:"name"`
	Local       string        `yaml:"local"`
	RemotePort  int           `yaml:"remote_port"`
	Zstd        ZstdSetting   `yaml:"zstd"`
	DialTimeout time.Duration `yaml:"dial_timeout"`
}

// ZstdSetting is false, true, or a level name in YAML.
type ZstdSetting struct {
	Enabled bool
	Level   compress.Level
}

func (z *ZstdSetting) UnmarshalYAML(n *yaml.Node) error {
	var b bool
	if err := n.Decode(&b); err == nil {
		*z = ZstdSetting{Enabled: b}
		return nil
	}
	var s string
	if err := n.Decode(&s); err != nil {
		return fmt.Errorf("line %d: zstd is true, false or a level", n.Line)
	}
	if s == "" || strings.EqualFold(s, "off") {
		*z = ZstdSetting{}
		return nil
	}
	l, err := compress.ParseLevel(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*z = ZstdSetting{Enabled: true, Level: l}
	return nil
}

// LoadClient reads a client configuration file.
func LoadClient(path string) (*Client, error) {
	var c Client
	if err := readYAML(path, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Build returns the client configuration.
func (c *Client) Build(log *slog.Logger) (client.Config, error) {
	var cfg client.Config
	kp, err := keypair(c.Noise.PrivateKey)
	if err != nil {
		return cfg, err
	}
	pub, err := secure.DecodeKey(c.Noise.ServerPublicKey)
	if err != nil {
		return cfg, fmt.Errorf("server_public_key: %w", err)
	}
	cfg = client.Config{
		Suite:        c.Noise.Cipher,
		Static:       kp,
		ServerPublic: pub,
		Stream:       c.Stream.build(),
		Logger:       log,
		RemotePprof:  c.RemotePprof,
		Pool: client.PoolOptions{
			MinIdle:        c.Pool.MinIdle,
			CreateRate:     c.Pool.CreateRate,
			CheckInterval:  c.Pool.CheckInterval,
			IdleTimeout:    c.Pool.IdleTimeout,
			MaxLifetime:    c.Pool.MaxLifetime,
			LifetimeJitter: c.Pool.LifetimeJitter,
			PingInterval:   c.Pool.PingInterval,
			MaxConns:       c.Pool.MaxConns,
			DisableReuse:   c.Pool.DisableReuse,
		},
	}
	if len(c.Paths) == 0 {
		return cfg, errors.New("paths: no paths")
	}
	for i, p := range c.Paths {
		path, err := buildPath(p)
		if err != nil {
			return cfg, fmt.Errorf("paths[%d] %q: %w", i, p.Name, err)
		}
		cfg.Paths = append(cfg.Paths, path)
	}
	for i, p := range c.Proxies {
		if p.Name == "" || p.Local == "" || p.RemotePort <= 0 {
			return cfg, fmt.Errorf("proxies[%d]: name, local and remote_port are required", i)
		}
		cfg.Proxies = append(cfg.Proxies, client.Proxy{
			Name: p.Name, Local: p.Local, RemotePort: p.RemotePort,
			Zstd: p.Zstd.Enabled, ZstdLevel: p.Zstd.Level, DialTimeout: p.DialTimeout,
		})
	}
	return cfg, nil
}

func buildPath(p PathSpec) (client.Path, error) {
	if p.Addr == "" {
		return client.Path{}, errors.New("addr is required")
	}
	host, _, err := net.SplitHostPort(p.Addr)
	if err != nil {
		return client.Path{}, fmt.Errorf("addr: %w", err)
	}
	dial := tcp.Dialer(p.Addr)
	if p.TLS != nil {
		sni := p.TLS.ServerName
		if sni == "" {
			sni = host
		}
		if dial, err = tlswrap.Dialer(dial, tlswrap.ClientOptions{ServerName: sni, Insecure: p.TLS.Insecure, CAFile: p.TLS.CA}); err != nil {
			return client.Path{}, err
		}
	}
	name := p.Name
	if name == "" {
		name = p.Addr
	}
	ensure := client.DefaultEnsureIdle
	if p.EnsureIdle != nil {
		ensure = *p.EnsureIdle
	}
	out := client.Path{Name: name, EnsureIdle: ensure}
	switch p.Transport {
	case "", transport.TCP:
		out.Transport, out.Dial = transport.TCP, dial
	case transport.HTTPUpgrade:
		out.Transport = transport.HTTPUpgrade
		out.Dial = httpupgrade.Dialer(dial, httpupgrade.Options{Path: p.Path, Host: p.Host, Headers: p.Headers}, host)
	default:
		return client.Path{}, fmt.Errorf("unknown transport %q (want tcp or httpupgrade)", p.Transport)
	}
	return out, nil
}
