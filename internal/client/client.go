// Package client is the private side of the tunnel. It keeps a control
// connection to the server, registers its proxies, and keeps pools of
// pre-established work connections parked at the server, one pool per path.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/pprof"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/pipe"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/socks5"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
)

// Path is one way to reach the server.
type Path struct {
	Name      string
	Transport string // transport name bound into the Noise prologue
	Dial      transport.DialFunc
	// EnsureIdle is how many idle work connections this path keeps.
	EnsureIdle int
}

// Proxy is a local service the client exposes through the server. The
// server's configuration decides where it listens for the proxy's name.
type Proxy struct {
	Name string
	// Local is the address each stream is forwarded to, unless Socks is set.
	Local string
	// Socks, when not nil, makes the proxy a SOCKS5 server: each stream is a
	// SOCKS5 session whose target this client resolves and connects to.
	Socks       *socks5.Server
	Zstd        bool
	ZstdLevel   compress.Level
	DialTimeout time.Duration
}

// PoolOptions mirror the session pool of the anytls fork.
type PoolOptions struct {
	// MinIdle idle connections per path survive IdleTimeout.
	MinIdle int
	// CreateRate bounds the connections one maintenance pass dials per
	// path; 0 is unlimited.
	CreateRate int
	// CheckInterval is the maintenance period.
	CheckInterval time.Duration
	// IdleTimeout retires idle connections beyond the protected ones.
	IdleTimeout time.Duration
	// MaxLifetime retires connections this old once idle, each with its
	// own lifetime drawn from MaxLifetime ± LifetimeJitter. 0 disables.
	MaxLifetime    time.Duration
	LifetimeJitter time.Duration
	// PingInterval is how often idle connections and the control
	// connection are pinged.
	PingInterval time.Duration
	// MaxConns bounds the work connections across all paths.
	MaxConns int
	// DisableReuse closes each work connection after one stream.
	DisableReuse bool
}

// Config configures a Client. A Client keeps one session to one server;
// a process that serves several servers runs one Client for each, see
// RunAll.
type Config struct {
	// Name identifies the server in logs when the process connects to
	// several; empty for a single server.
	Name         string
	Suite        secure.Suite
	Static       noise.DHKey
	ServerPublic []byte
	Paths        []Path
	Proxies      []Proxy
	Pool         PoolOptions
	Stream       stream.Options
	Logger       *slog.Logger
	// RemotePprof lets the server read this process's pprof handlers
	// through the tunnel.
	RemotePprof bool
	// ReportStats sends the server a STATS frame every PingInterval, which
	// the server exports as metrics labelled with this client's name.
	ReportStats bool
	// Version is reported in STATS.
	Version string
}

const (
	DefaultCheckInterval = 30 * time.Second
	DefaultIdleTimeout   = 5 * time.Minute
	DefaultPingInterval  = 15 * time.Second
	DefaultMaxConns      = 128
	DefaultEnsureIdle    = 4
	DefaultDialTimeout   = 3 * time.Second
	maxBackoff           = 30 * time.Second
	// retireGrace is how long a retired idle connection waits for the
	// server to close it before closing it itself.
	retireGrace = 10 * time.Second
)

// Client is the tunnel client.
type Client struct {
	cfg     Config
	log     *slog.Logger
	proxies map[string]*Proxy
	current atomic.Pointer[session]

	// Counters that outlive sessions, reported in STATS.
	proxyStats map[string]*proxyCounters
	dialFails  map[string]*atomic.Int64 // by path name
}

// The in-process pprof server is shared by every Client in the process.
var (
	pprofOnce sync.Once
	pprofLn   *pipe.Listener
)

// dialPprof connects to the in-process pprof server, started on first use.
func (c *Client) dialPprof() (net.Conn, error) {
	pprofOnce.Do(func() {
		pprofLn = pipe.NewListener()
		mux := http.NewServeMux()
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
		go func() { _ = (&http.Server{Handler: mux}).Serve(pprofLn) }()
	})
	return pprofLn.Dial()
}

// New checks cfg and returns a client.
func New(cfg Config) (*Client, error) {
	if _, err := cfg.Suite.CipherSuite(); err != nil {
		return nil, err
	}
	if len(cfg.Paths) == 0 {
		return nil, errors.New("client: no paths")
	}
	if len(cfg.ServerPublic) != secure.KeyLen {
		return nil, errors.New("client: no server public key")
	}
	p := &cfg.Pool
	if p.CheckInterval <= 0 {
		p.CheckInterval = DefaultCheckInterval
	}
	if p.IdleTimeout <= 0 {
		p.IdleTimeout = DefaultIdleTimeout
	}
	if p.PingInterval <= 0 {
		p.PingInterval = DefaultPingInterval
	}
	if p.MaxConns <= 0 {
		p.MaxConns = DefaultMaxConns
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Name != "" {
		cfg.Logger = cfg.Logger.With("server", cfg.Name)
	}
	c := &Client{
		cfg: cfg, log: cfg.Logger, proxies: make(map[string]*Proxy),
		proxyStats: make(map[string]*proxyCounters), dialFails: make(map[string]*atomic.Int64),
	}
	for _, p := range cfg.Paths {
		if c.dialFails[p.Name] == nil {
			c.dialFails[p.Name] = new(atomic.Int64)
		}
	}
	for i := range cfg.Proxies {
		px := &cfg.Proxies[i]
		if px.DialTimeout <= 0 {
			px.DialTimeout = DefaultDialTimeout
		}
		if px.Socks == nil && px.Local == "" {
			return nil, fmt.Errorf("client: proxy %q has neither a local address nor socks", px.Name)
		}
		if _, dup := c.proxies[px.Name]; dup {
			return nil, fmt.Errorf("client: proxy %q defined twice", px.Name)
		}
		c.proxies[px.Name] = px
		c.proxyStats[px.Name] = new(proxyCounters)
	}
	return c, nil
}

// Run keeps a session to the server until ctx ends, reconnecting with
// exponential backoff.
func (c *Client) Run(ctx context.Context) error {
	backoff := time.Second
	for {
		start := time.Now()
		err := c.runSession(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		c.log.Warn("session ended, reconnecting", "err", err, "in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(2*backoff, maxBackoff)
	}
}

// RunAll runs every client until ctx ends. Each keeps its own session to
// its own server, so one server going down does not affect the others.
func RunAll(ctx context.Context, clients []*Client) {
	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Run(ctx)
		}()
	}
	wg.Wait()
}

func (c *Client) hello(role, sid, path string) []byte {
	b, _ := json.Marshal(proto.Hello{
		Version:      proto.Version,
		Role:         role,
		Session:      sid,
		Path:         path,
		Time:         time.Now().Unix(),
		PingInterval: c.cfg.Pool.PingInterval.Milliseconds(),
	})
	return b
}

// handshake dials p and runs the Noise handshake.
func (c *Client) handshake(ctx context.Context, p *Path, role, sid string) (*secure.Conn, proto.Welcome, error) {
	var w proto.Welcome
	ctx, cancel := context.WithTimeout(ctx, secure.HandshakeTimeout)
	defer cancel()
	raw, err := p.Dial(ctx)
	if err != nil {
		return nil, w, err
	}
	sc, reply, err := secure.Client(ctx, raw, secure.ClientConfig{
		Suite: c.cfg.Suite, Static: c.cfg.Static, ServerPublic: c.cfg.ServerPublic, Transport: p.Transport,
	}, c.hello(role, sid, p.Name))
	if err != nil {
		_ = raw.Close()
		metrics.HandshakeFailed.Inc()
		return nil, w, err
	}
	if err := json.Unmarshal(reply, &w); err != nil {
		_ = sc.Close()
		return nil, w, fmt.Errorf("bad welcome: %w", err)
	}
	metrics.HandshakeOK.Inc()
	return sc, w, nil
}

func (c *Client) runSession(ctx context.Context) error {
	var ctrl *secure.Conn
	var welcome proto.Welcome
	var errs []error
	for i := range c.cfg.Paths {
		p := &c.cfg.Paths[i]
		sc, w, err := c.handshake(ctx, p, proto.RoleControl, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("path %s: %w", p.Name, err))
			continue
		}
		ctrl, welcome = sc, w
		break
	}
	if ctrl == nil {
		return errors.Join(errs...)
	}
	defer ctrl.Close()

	reg := proto.Register{}
	for _, px := range c.cfg.Proxies {
		reg.Proxies = append(reg.Proxies, proto.ProxySpec{
			Name: px.Name, Zstd: px.Zstd, ZstdLevel: px.ZstdLevel.String(),
		})
	}
	body, _ := json.Marshal(reg)
	if err := ctrl.WriteFrame(proto.TypeRegister, 0, body); err != nil {
		return err
	}
	_ = ctrl.SetReadDeadline(time.Now().Add(secure.HandshakeTimeout))
	typ, _, body, err := ctrl.ReadFrame()
	if err != nil {
		return fmt.Errorf("read REGISTER_ACK: %w", err)
	}
	if typ != proto.TypeRegisterAck {
		return fmt.Errorf("expected REGISTER_ACK, got %s", proto.TypeName(typ))
	}
	var ack proto.RegisterAck
	if err := json.Unmarshal(body, &ack); err != nil {
		return err
	}
	for _, r := range ack.Results {
		if r.OK {
			c.log.Info("proxy registered", "proxy", r.Name, "server_addr", r.Listen)
		} else {
			c.log.Error("proxy refused by the server", "proxy", r.Name, "err", r.Error)
		}
	}

	ss := newSession(ctx, c, welcome.Session, ctrl)
	ss.reportStats = c.cfg.ReportStats && welcome.HasFeature(proto.FeatureStats)
	c.current.Store(ss)
	defer c.current.CompareAndSwap(ss, nil)
	defer ss.close()
	c.log.Info("connected", "session", welcome.Session[:min(8, len(welcome.Session))], "remote", ctrl.RemoteAddr().String())
	ss.startPools()
	return ss.controlLoop()
}

// Stats describes the work connections of the current session per path.
type Stats map[string]PathStat

// PathStat counts one path's work connections.
type PathStat struct {
	Total, Idle, Dialing int
	Failures             int
}

// Stats reports the current session's pools, nil when disconnected.
func (c *Client) Stats() Stats {
	ss := c.current.Load()
	if ss == nil {
		return nil
	}
	out := Stats{}
	for _, p := range ss.pools {
		out[p.path.Name] = p.stat()
	}
	return out
}

// session is one control connection's lifetime.
type session struct {
	c      *Client
	id     string
	ctrl   *secure.Conn
	ctx    context.Context
	cancel context.CancelFunc
	pools  []*pool
	total  atomic.Int64 // work connections across pools, dialing included
	wg     sync.WaitGroup
	// reportStats is set when the server accepts STATS and we send them.
	reportStats bool
}

func newSession(parent context.Context, c *Client, id string, ctrl *secure.Conn) *session {
	ctx, cancel := context.WithCancel(parent)
	ss := &session{c: c, id: id, ctrl: ctrl, ctx: ctx, cancel: cancel}
	for i := range c.cfg.Paths {
		ss.pools = append(ss.pools, newPool(ss, &c.cfg.Paths[i]))
	}
	return ss
}

func (ss *session) startPools() {
	for _, p := range ss.pools {
		ss.wg.Add(1)
		go func() {
			defer ss.wg.Done()
			p.maintain()
		}()
	}
}

func (ss *session) close() {
	ss.cancel()
	_ = ss.ctrl.Close()
	for _, p := range ss.pools {
		p.closeAll()
	}
	ss.wg.Wait()
}

func (ss *session) controlLoop() error {
	interval := ss.c.cfg.Pool.PingInterval
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		if ss.reportStats && ss.sendStats() != nil {
			_ = ss.ctrl.Close()
			return
		}
		for {
			select {
			case <-ss.ctx.Done():
				return
			case <-t.C:
				var b [8]byte
				if err := ss.ctrl.WriteFrame(proto.TypePing, 0, b[:]); err != nil {
					_ = ss.ctrl.Close()
					return
				}
				if ss.reportStats && ss.sendStats() != nil {
					_ = ss.ctrl.Close()
					return
				}
			}
		}
	}()
	for {
		_ = ss.ctrl.SetReadDeadline(time.Now().Add(3 * interval))
		typ, _, body, err := ss.ctrl.ReadFrame()
		if err != nil {
			return fmt.Errorf("control connection: %w", err)
		}
		switch typ {
		case proto.TypePong:
		case proto.TypePing:
			if err := ss.ctrl.WriteFrame(proto.TypePong, 0, body); err != nil {
				return err
			}
		case proto.TypeNeedConns:
			var n proto.NeedConns
			if err := json.Unmarshal(body, &n); err == nil {
				ss.needConns(n.Waiting)
			}
		default:
			return fmt.Errorf("unexpected %s on the control connection", proto.TypeName(typ))
		}
	}
}

// needConns dials connections for users waiting at the server, on the
// healthiest path, less those already being dialed.
func (ss *session) needConns(waiting int) {
	var best *pool
	for _, p := range ss.pools {
		if best == nil || p.healthier(best) {
			best = p
		}
	}
	dialing := 0
	for _, p := range ss.pools {
		dialing += p.dialingCount()
	}
	if n := waiting - dialing; n > 0 {
		ss.c.log.Debug("server needs connections", "waiting", waiting, "dialing", dialing, "path", best.path.Name)
		best.dialN(n)
	}
}

// reserve takes one slot under MaxConns.
func (ss *session) reserve() bool {
	for {
		n := ss.total.Load()
		if n >= int64(ss.c.cfg.Pool.MaxConns) {
			return false
		}
		if ss.total.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (ss *session) unreserve() { ss.total.Add(-1) }

func (ss *session) dialLocal(ctx context.Context, px *Proxy) (net.Conn, error) {
	d := net.Dialer{Timeout: px.DialTimeout, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", px.Local)
}
