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
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/server"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/socks5"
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

// Logging configures the logs.
type Logging struct {
	LogLevel string `yaml:"log_level"`
	LogJSON  bool   `yaml:"log_json"`
}

// Logger builds the configured logger.
func (o Logging) Logger() (*slog.Logger, error) {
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

// PprofEnabled reports whether the metrics address also serves pprof: on
// unless pprof is set to false.
func (c *Server) PprofEnabled() bool { return c.Pprof == nil || *c.Pprof }

// StartMetrics serves reg at /metrics when an address is configured, with
// /debug/pprof/ when PprofEnabled and the routes of admin, when not nil,
// under /clients.
func (c *Server) StartMetrics(log *slog.Logger, reg *prometheus.Registry, admin http.Handler) error {
	if c.Metrics == "" {
		return nil
	}
	ln, err := net.Listen("tcp", c.Metrics)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	pprof := c.PprofEnabled()
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/", metrics.Handler(reg, pprof))
		if admin != nil {
			mux.Handle("/clients", admin)
			mux.Handle("/clients/", admin)
		}
		srv := &httpServer{handler: mux}
		if err := srv.serve(ln); err != nil {
			log.Error("metrics server stopped", "err", err)
		}
	}()
	log.Info("metrics listening", "addr", ln.Addr().String(), "pprof", pprof)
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
	Logging `yaml:",inline"`
	// Metrics is the address of /metrics, /clients and, with Pprof,
	// /debug/pprof/ and /clients/<name>/debug/pprof/.
	Metrics string `yaml:"metrics"`
	// Pprof defaults to on; profiles cost nothing until requested.
	Pprof *bool `yaml:"pprof"`
	// RemoteWrite pushes the same metrics to Prometheus remote-write
	// endpoints, with or without Metrics.
	RemoteWrite []RemoteWriteSpec `yaml:"remote_write"`
	Noise       Noise             `yaml:"noise"`
	Listen      []ListenSpec      `yaml:"listen"`
	Clients     []ClientSpec      `yaml:"clients"`
	// ProxyBind is no longer used: each service names its listen address.
	ProxyBind    string         `yaml:"proxy_bind"`
	Pool         ServerPoolSpec `yaml:"pool"`
	Stream       StreamOptions  `yaml:"stream"`
	MaxClockSkew *time.Duration `yaml:"max_clock_skew"`
}

// ListenSpec is one transport listener.
type ListenSpec struct {
	// Name labels the work connections of this listener in metrics; the
	// default is "<transport>[+tls]/<addr>".
	Name      string     `yaml:"name"`
	Transport string     `yaml:"transport"`
	Addr      string     `yaml:"addr"`
	Path      string     `yaml:"path"`
	Host      string     `yaml:"host"`
	Fallback  string     `yaml:"fallback"`
	TLS       *ServerTLS `yaml:"tls"`
}

// ServerTLS names the certificate files.
type ServerTLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// ClientSpec is one authorized client.
type ClientSpec struct {
	Name      string `yaml:"name"`
	PublicKey string `yaml:"public_key"`
	// Services are the proxies the client may register and where the
	// server listens for each one.
	Services []ServiceSpec `yaml:"services"`
	// AllowedPorts is no longer used: services replace it.
	AllowedPorts yaml.Node `yaml:"allowed_ports"`
	MaxConns     int       `yaml:"max_conns"`
}

// ServiceSpec is one proxy a client may register, by name, and the address
// the server listens on for it.
type ServiceSpec struct {
	Name   string `yaml:"name"`
	Listen string `yaml:"listen"`
}

// ServerPoolSpec tunes the server side of the pool.
type ServerPoolSpec struct {
	OpenTimeout    time.Duration `yaml:"open_timeout"`
	OpenAckTimeout time.Duration `yaml:"open_ack_timeout"`
	ProbeInterval  time.Duration `yaml:"probe_interval"`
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
	if c.ProxyBind != "" {
		return cfg, errors.New("proxy_bind is no longer supported: give each service under clients[].services its own listen address")
	}
	for i, cl := range c.Clients {
		if !cl.AllowedPorts.IsZero() {
			return cfg, fmt.Errorf("clients[%d] %q: allowed_ports is no longer supported: "+
				"list the client's services, each with a name and a listen address", i, cl.Name)
		}
		pub, err := secure.DecodeKey(cl.PublicKey)
		if err != nil {
			return cfg, fmt.Errorf("clients[%d] %q: public_key: %w", i, cl.Name, err)
		}
		auth := server.ClientAuth{Name: cl.Name, PublicKey: pub, MaxConns: cl.MaxConns}
		for j, sv := range cl.Services {
			if sv.Name == "" || sv.Listen == "" {
				return cfg, fmt.Errorf("clients[%d] %q: services[%d]: name and listen are required", i, cl.Name, j)
			}
			if _, _, err := net.SplitHostPort(sv.Listen); err != nil {
				return cfg, fmt.Errorf("clients[%d] %q: services[%d] %q: listen: %w", i, cl.Name, j, sv.Name, err)
			}
			auth.Services = append(auth.Services, server.Service{Name: sv.Name, Listen: sv.Listen})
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
		lname := l.Name
		if lname == "" {
			lname = name
			if l.TLS != nil {
				lname += "+tls"
			}
			lname += "/" + l.Addr
		}
		cfg.Listeners = append(cfg.Listeners, server.Listener{Listener: ln, Transport: name, Name: lname})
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
	Logging `yaml:",inline"`
	// Metrics and Pprof are no longer served by the client, which reports
	// to the server instead; they are accepted so old files still load.
	Metrics string `yaml:"metrics"`
	Pprof   *bool  `yaml:"pprof"`
	Noise   Noise  `yaml:"noise"`
	// Paths reach the one server. Use Servers instead to connect to
	// several servers at once.
	Paths []PathSpec `yaml:"paths"`
	// Servers lists servers that share one configuration: the same
	// server key, the same authorized client key and the same services.
	// The client keeps a session and pools to each of them.
	Servers []ServerSpec   `yaml:"servers"`
	Pool    ClientPoolSpec `yaml:"pool"`
	Proxies []ProxySpec    `yaml:"proxies"`
	Stream  StreamOptions  `yaml:"stream"`
	// RemotePprof lets the server read this client's pprof handlers; on
	// unless set to false.
	RemotePprof *bool `yaml:"remote_pprof"`
	// ReportStats sends the server this client's resource use and pool
	// state for its metrics; on unless set to false.
	ReportStats *bool `yaml:"report_stats"`
	// DNSCache tunes the cache that socks5h proxies resolve names through,
	// one for the whole process.
	DNSCache DNSCacheSpec `yaml:"dns_cache"`
}

// DNSCacheSpec tunes the client's DNS cache. A negative ttl or negative_ttl
// turns that kind of caching off.
type DNSCacheSpec struct {
	TTL           time.Duration `yaml:"ttl"`
	NegativeTTL   time.Duration `yaml:"negative_ttl"`
	Size          int           `yaml:"size"`
	LookupTimeout time.Duration `yaml:"lookup_timeout"`
}

func orTrue(b *bool) bool { return b == nil || *b }

// ServerSpec is one server the client connects to.
type ServerSpec struct {
	Name  string     `yaml:"name"`
	Paths []PathSpec `yaml:"paths"`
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

// ProxySpec is one exposed local service. The server's service of the same
// name decides where it listens.
type ProxySpec struct {
	Name string `yaml:"name"`
	// Type is "tcp", the default, which forwards every connection to Local,
	// or "socks5h" (also "socks5"), which makes the proxy a SOCKS5 server
	// whose targets this client resolves and connects to.
	Type  string `yaml:"type"`
	Local string `yaml:"local"`
	// Users require username/password authentication of a socks5h proxy.
	Users []SocksUser `yaml:"users"`
	// HandshakeTimeout bounds a socks5h session's handshake.
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"`
	// RemotePort is no longer used and is accepted so old files still
	// load: the server decides the address.
	RemotePort  int           `yaml:"remote_port"`
	Zstd        ZstdSetting   `yaml:"zstd"`
	DialTimeout time.Duration `yaml:"dial_timeout"`
}

// SocksUser is one username and password of a socks5h proxy. The password
// is given inline or, with password_file, read from a file.
type SocksUser struct {
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
}

// Proxy types.
const (
	ProxyTCP     = "tcp"
	ProxySocks5h = "socks5h"
	ProxySocks5  = "socks5"
)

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

// Build returns one client configuration for each server.
func (c *Client) Build(log *slog.Logger) ([]client.Config, error) {
	if c.Metrics != "" || c.Pprof != nil {
		log.Warn("metrics and pprof are ignored on the client: it reports to the server's metrics, " +
			"and the server reads its profiles through the tunnel (remote_pprof)")
	}
	kp, err := keypair(c.Noise.PrivateKey)
	if err != nil {
		return nil, err
	}
	pub, err := secure.DecodeKey(c.Noise.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("server_public_key: %w", err)
	}
	base := client.Config{
		Suite:        c.Noise.Cipher,
		Static:       kp,
		ServerPublic: pub,
		Stream:       c.Stream.build(),
		Logger:       log,
		RemotePprof:  orTrue(c.RemotePprof),
		ReportStats:  orTrue(c.ReportStats),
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
	var cache *socks5.Cache
	for i, p := range c.Proxies {
		if p.Name == "" {
			return nil, fmt.Errorf("proxies[%d]: name is required", i)
		}
		if p.RemotePort != 0 {
			log.Warn("remote_port is ignored: the server's services decide where each proxy listens",
				"proxy", p.Name, "remote_port", p.RemotePort)
		}
		px := client.Proxy{
			Name: p.Name, Local: p.Local,
			Zstd: p.Zstd.Enabled, ZstdLevel: p.Zstd.Level, DialTimeout: p.DialTimeout,
		}
		switch strings.ToLower(p.Type) {
		case "", ProxyTCP:
			if p.Local == "" {
				return nil, fmt.Errorf("proxies[%d] %q: local is required", i, p.Name)
			}
			if len(p.Users) > 0 || p.HandshakeTimeout != 0 {
				return nil, fmt.Errorf("proxies[%d] %q: users and handshake_timeout need type socks5h", i, p.Name)
			}
		case ProxySocks5h, ProxySocks5:
			if p.Local != "" {
				return nil, fmt.Errorf("proxies[%d] %q: a socks5h proxy has no local address: "+
					"each user names its own target", i, p.Name)
			}
			users, err := socksUsers(p.Users)
			if err != nil {
				return nil, fmt.Errorf("proxies[%d] %q: %w", i, p.Name, err)
			}
			if cache == nil {
				cache = socks5.NewCache(socks5.CacheOptions{
					TTL: c.DNSCache.TTL, NegativeTTL: c.DNSCache.NegativeTTL,
					Size: c.DNSCache.Size, LookupTimeout: c.DNSCache.LookupTimeout,
				})
			}
			px.Socks = &socks5.Server{
				Users: users, Cache: cache, DialTimeout: p.DialTimeout, HandshakeTimeout: p.HandshakeTimeout,
			}
			if len(users) == 0 {
				log.Warn("socks5h proxy without users: anyone who reaches the server's listen address "+
					"can connect to any host this client reaches", "proxy", p.Name)
			}
		default:
			return nil, fmt.Errorf("proxies[%d] %q: unknown type %q (want tcp or socks5h)", i, p.Name, p.Type)
		}
		base.Proxies = append(base.Proxies, px)
	}

	servers := c.Servers
	switch {
	case len(c.Paths) > 0 && len(servers) > 0:
		return nil, errors.New("paths and servers are exclusive: put the paths under servers")
	case len(servers) == 0 && len(c.Paths) == 0:
		return nil, errors.New("paths: no paths")
	case len(servers) == 0:
		servers = []ServerSpec{{Paths: c.Paths}}
	}
	seen := map[string]bool{}
	var out []client.Config
	for i, s := range servers {
		where := "paths"
		if len(c.Servers) > 0 {
			if s.Name == "" {
				return nil, fmt.Errorf("servers[%d]: name is required", i)
			}
			if seen[s.Name] {
				return nil, fmt.Errorf("servers[%d]: server %q defined twice", i, s.Name)
			}
			seen[s.Name] = true
			if len(s.Paths) == 0 {
				return nil, fmt.Errorf("servers[%d] %q: no paths", i, s.Name)
			}
			where = fmt.Sprintf("servers[%d] %q: paths", i, s.Name)
		}
		cfg := base
		cfg.Name = s.Name
		cfg.Proxies = append([]client.Proxy(nil), base.Proxies...)
		for j, p := range s.Paths {
			path, err := buildPath(p)
			if err != nil {
				return nil, fmt.Errorf("%s[%d] %q: %w", where, j, p.Name, err)
			}
			cfg.Paths = append(cfg.Paths, path)
		}
		out = append(out, cfg)
	}
	return out, nil
}

func socksUsers(specs []SocksUser) (map[string]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	users := map[string]string{}
	for j, u := range specs {
		pass := u.Password
		if u.PasswordFile != "" {
			if pass != "" {
				return nil, fmt.Errorf("users[%d]: password and password_file are exclusive", j)
			}
			b, err := os.ReadFile(u.PasswordFile)
			if err != nil {
				return nil, fmt.Errorf("users[%d]: %w", j, err)
			}
			pass = strings.TrimRight(string(b), "\r\n")
		}
		// RFC 1929 carries each in one length byte, and an empty one
		// cannot be told from a missing one.
		if len(u.Username) == 0 || len(u.Username) > 255 || len(pass) == 0 || len(pass) > 255 {
			return nil, fmt.Errorf("users[%d]: username and password must be 1 to 255 bytes", j)
		}
		if _, dup := users[u.Username]; dup {
			return nil, fmt.Errorf("users[%d]: user %q defined twice", j, u.Username)
		}
		users[u.Username] = pass
	}
	return users, nil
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
