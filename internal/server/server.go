// Package server is the public side of the tunnel. It accepts control and
// work connections from clients, listens on the address it configures for
// each proxy they register, and places each user connection on an idle work
// connection.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// Service is a proxy a client may register, and the address the server
// listens on for it. The server, not the client, decides the address.
type Service struct {
	Name   string
	Listen string // host:port
}

// ClientAuth is a client the server accepts.
type ClientAuth struct {
	Name      string
	PublicKey []byte
	// Services are the proxies the client may register, by name.
	Services []Service
	// MaxConns bounds the client's work connections; 0 means DefaultMaxConns.
	MaxConns int
}

func (c *ClientAuth) service(name string) (Service, bool) {
	for _, s := range c.Services {
		if s.Name == name {
			return s, true
		}
	}
	return Service{}, false
}

// Listener is a transport listener and the transport name it speaks.
type Listener struct {
	net.Listener
	Transport string
	// Name labels the work connections that arrive here in metrics; empty
	// means "<transport>/<address>".
	Name string
}

func (l Listener) name() string {
	if l.Name != "" {
		return l.Name
	}
	return l.Transport + "/" + l.Addr().String()
}

// Config configures a Server.
type Config struct {
	Suite     secure.Suite
	Static    noise.DHKey
	Listeners []Listener
	Clients   []ClientAuth
	// OpenTimeout bounds how long a user connection waits for a work
	// connection, retries included.
	OpenTimeout time.Duration
	// OpenAckTimeout bounds the wait for one OPEN_ACK. A connection that
	// does not answer in time is closed and the stream retried on another.
	OpenAckTimeout time.Duration
	// ProbeInterval is how often idle work connections are pinged; one
	// silent for three intervals is closed.
	ProbeInterval time.Duration
	// MaxClockSkew bounds the difference between a client's Hello time and
	// ours; 0 disables the check.
	MaxClockSkew time.Duration
	Stream       stream.Options
	Logger       *slog.Logger
}

const (
	DefaultMaxConns       = 256
	DefaultOpenTimeout    = 10 * time.Second
	DefaultOpenAckTimeout = 5 * time.Second
	DefaultProbeInterval  = 15 * time.Second
	DefaultMaxClockSkew   = 2 * time.Minute
	// firstFrameTimeout bounds the wait for a new connection's first frame,
	// which proves the client holds the session keys.
	firstFrameTimeout = 10 * time.Second
	// needConnsInterval spaces NEED_CONNS requests while waiters remain.
	needConnsInterval = 500 * time.Millisecond
)

// Server is the tunnel server.
type Server struct {
	cfg     Config
	log     *slog.Logger
	clients map[string]*ClientAuth // by public key

	mu       sync.Mutex
	sessions map[string]*session // by public key: the active session
	pending  map[string]*session // by session id: awaiting REGISTER

	// Counters that outlive sessions, so they do not reset when a client
	// reconnects.
	statMu      sync.Mutex
	proxyStats  map[proxyKey]*proxyStats
	workAccepts map[workKey]*atomic.Int64
}

// New checks cfg and returns a server.
func New(cfg Config) (*Server, error) {
	if _, err := cfg.Suite.CipherSuite(); err != nil {
		return nil, err
	}
	if len(cfg.Static.Private) != secure.KeyLen {
		return nil, errors.New("server: no static key")
	}
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = DefaultOpenTimeout
	}
	if cfg.OpenAckTimeout <= 0 {
		cfg.OpenAckTimeout = DefaultOpenAckTimeout
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = DefaultProbeInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{
		cfg:      cfg,
		log:      cfg.Logger,
		clients:  make(map[string]*ClientAuth),
		sessions: make(map[string]*session),
		pending:  make(map[string]*session),

		proxyStats:  make(map[proxyKey]*proxyStats),
		workAccepts: make(map[workKey]*atomic.Int64),
	}
	listens := map[string]string{} // listen address -> client
	for i := range cfg.Clients {
		c := &cfg.Clients[i]
		if len(c.PublicKey) != secure.KeyLen {
			return nil, fmt.Errorf("server: client %q has no valid public key", c.Name)
		}
		names := map[string]bool{}
		for _, sv := range c.Services {
			if sv.Name == "" || sv.Listen == "" {
				return nil, fmt.Errorf("server: client %q: a service needs a name and a listen address", c.Name)
			}
			if strings.HasPrefix(sv.Name, proto.ReservedPrefix) {
				return nil, fmt.Errorf("server: client %q: service names starting with %q are reserved", c.Name, proto.ReservedPrefix)
			}
			if names[sv.Name] {
				return nil, fmt.Errorf("server: client %q: service %q defined twice", c.Name, sv.Name)
			}
			names[sv.Name] = true
			if _, port, err := net.SplitHostPort(sv.Listen); err != nil {
				return nil, fmt.Errorf("server: client %q: service %q: listen: %w", c.Name, sv.Name, err)
			} else if port != "0" {
				if owner, dup := listens[sv.Listen]; dup {
					return nil, fmt.Errorf("server: client %q: service %q: listen address %s is also used by client %q",
						c.Name, sv.Name, sv.Listen, owner)
				}
				listens[sv.Listen] = c.Name
			}
		}
		if c.MaxConns <= 0 {
			c.MaxConns = DefaultMaxConns
		}
		s.clients[string(c.PublicKey)] = c
	}
	return s, nil
}

// Serve accepts on every listener until ctx ends, then closes them and all
// sessions.
func (s *Server) Serve(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, l := range s.cfg.Listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.acceptLoop(ctx, l)
		}()
	}
	<-ctx.Done()
	for _, l := range s.cfg.Listeners {
		_ = l.Close()
	}
	wg.Wait()
	s.mu.Lock()
	var all []*session
	for _, ss := range s.sessions {
		all = append(all, ss)
	}
	for _, ss := range s.pending {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.close("server shutting down")
	}
	return nil
}

func (s *Server) acceptLoop(ctx context.Context, l Listener) {
	var delay time.Duration
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.log.Warn("accept failed", "addr", l.Addr().String(), "err", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		go s.handleRaw(ctx, raw, l)
	}
}

// accepted is what the authorizer decided about a connection.
type accepted struct {
	client *ClientAuth
	hello  proto.Hello
	sess   *session // the session a work connection joins
	newID  string   // the id assigned to a control connection
}

func (s *Server) handleRaw(ctx context.Context, raw net.Conn, l Listener) {
	transport := l.Transport
	var acc accepted
	sc, err := secure.Server(ctx, raw, secure.ServerConfig{
		Suite: s.cfg.Suite, Static: s.cfg.Static, Transport: transport,
	}, func(peer, helloBytes []byte) ([]byte, error) {
		return s.authorize(peer, helloBytes, &acc)
	})
	if err != nil {
		metrics.HandshakeFailed.Inc()
		s.log.Debug("handshake failed", "remote", raw.RemoteAddr().String(), "transport", transport, "err", err)
		_ = raw.Close()
		return
	}
	metrics.HandshakeOK.Inc()
	switch acc.hello.Role {
	case proto.RoleControl:
		s.runControl(sc, acc)
	case proto.RoleWork:
		in := ingress{listener: l.name()}
		if h, ok := raw.(interface{ UpgradeHost() string }); ok {
			in.host = h.UpgradeHost()
		}
		acc.sess.addWorkConn(sc, acc.hello.Path, in)
	}
}

func (s *Server) authorize(peer, helloBytes []byte, acc *accepted) ([]byte, error) {
	client := s.clients[string(peer)]
	if client == nil {
		return nil, errors.New("unknown client key")
	}
	var h proto.Hello
	if err := json.Unmarshal(helloBytes, &h); err != nil {
		return nil, fmt.Errorf("bad hello: %w", err)
	}
	if h.Version != proto.Version {
		return nil, fmt.Errorf("client speaks version %d, want %d", h.Version, proto.Version)
	}
	if s.cfg.MaxClockSkew > 0 {
		skew := time.Since(time.Unix(h.Time, 0))
		if skew > s.cfg.MaxClockSkew || -skew > s.cfg.MaxClockSkew {
			return nil, fmt.Errorf("client clock is off by %v", skew.Round(time.Second))
		}
	}
	acc.client, acc.hello = client, h
	switch h.Role {
	case proto.RoleControl:
		var id [16]byte
		_, _ = rand.Read(id[:])
		acc.newID = hex.EncodeToString(id[:])
		return json.Marshal(proto.Welcome{Session: acc.newID, Features: []string{proto.FeatureStats}})
	case proto.RoleWork:
		s.mu.Lock()
		ss := s.sessions[string(peer)]
		s.mu.Unlock()
		if ss == nil || ss.id != h.Session {
			return nil, errors.New("work connection for an unknown session")
		}
		acc.sess = ss
		return json.Marshal(proto.Welcome{Session: ss.id})
	default:
		return nil, fmt.Errorf("unknown role %q", h.Role)
	}
}

// runControl serves a control connection. The session only becomes active
// on the first valid frame, a REGISTER: a replayed first handshake message
// yields a connection whose sender cannot produce one, so it never replaces
// the client's live session.
func (s *Server) runControl(sc *secure.Conn, acc accepted) {
	pingInterval := time.Duration(acc.hello.PingInterval) * time.Millisecond
	if pingInterval <= 0 {
		pingInterval = 15 * time.Second
	}
	ss := newSession(s, acc.client, acc.newID, sc, pingInterval)
	s.mu.Lock()
	s.pending[ss.id] = ss
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, ss.id)
		s.mu.Unlock()
	}()

	_ = sc.SetReadDeadline(time.Now().Add(firstFrameTimeout))
	typ, _, body, err := sc.ReadFrame()
	if err != nil || typ != proto.TypeRegister {
		s.log.Debug("control connection sent no REGISTER", "client", acc.client.Name, "err", err)
		_ = sc.Close()
		return
	}
	var reg proto.Register
	if err := json.Unmarshal(body, &reg); err != nil {
		s.log.Warn("bad REGISTER", "client", acc.client.Name, "err", err)
		_ = sc.Close()
		return
	}

	s.mu.Lock()
	old := s.sessions[string(acc.client.PublicKey)]
	s.sessions[string(acc.client.PublicKey)] = ss
	delete(s.pending, ss.id)
	s.mu.Unlock()
	if old != nil {
		old.close("replaced by a new session")
	}
	s.log.Info("client connected", "client", acc.client.Name, "session", ss.id[:8], "remote", sc.RemoteAddr().String())
	ss.run(reg)

	s.mu.Lock()
	if s.sessions[string(acc.client.PublicKey)] == ss {
		delete(s.sessions, string(acc.client.PublicKey))
	}
	s.mu.Unlock()
}

// SessionCount is the number of connected clients.
func (s *Server) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// PoolStats reports each connected client's work connections.
func (s *Server) PoolStats() map[string]PoolStat {
	s.mu.Lock()
	all := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		all = append(all, ss)
	}
	s.mu.Unlock()
	out := make(map[string]PoolStat, len(all))
	for _, ss := range all {
		out[ss.client.Name] = ss.stats()
	}
	return out
}

// ProxyAddrs maps each proxy of the named client's session to the address
// the server listens on for it; nil when the client is not connected.
func (s *Server) ProxyAddrs(client string) map[string]string {
	s.mu.Lock()
	var ss *session
	for _, x := range s.sessions {
		if x.client.Name == client {
			ss = x
		}
	}
	s.mu.Unlock()
	if ss == nil {
		return nil
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	out := make(map[string]string, len(ss.proxies))
	for name, p := range ss.proxies {
		if !strings.HasPrefix(name, proto.ReservedPrefix) {
			out[name] = p.addr
		}
	}
	return out
}
