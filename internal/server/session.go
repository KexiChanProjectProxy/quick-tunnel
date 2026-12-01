package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// session is one connected client: its control connection, its proxies and
// its pool of work connections.
type session struct {
	srv          *Server
	client       *ClientAuth
	id           string
	ctrl         *secure.Conn
	pingInterval time.Duration
	log          *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	closed   bool
	conns    map[*workConn]struct{}
	idle     []*workConn
	waiters  []*waiter
	seq      uint64
	lastNeed time.Time
	proxies  map[string]*proxy
	report   *proto.ClientStats // the client's last STATS
	reportAt time.Time
}

type proxy struct {
	spec  proto.ProxySpec
	addr  string // the address the proxy listens on
	level compress.Level
	ln    net.Listener
	stats *proxyStats // nil for internal proxies
}

type waiter struct{ ch chan *workConn }

// PoolStat describes a client's pool.
type PoolStat struct {
	Total, Idle, Waiting int
}

func newSession(srv *Server, client *ClientAuth, id string, ctrl *secure.Conn, pingInterval time.Duration) *session {
	ctx, cancel := context.WithCancel(context.Background())
	return &session{
		srv:          srv,
		client:       client,
		id:           id,
		ctrl:         ctrl,
		pingInterval: pingInterval,
		log:          srv.log.With("client", client.Name),
		ctx:          ctx,
		cancel:       cancel,
		conns:        make(map[*workConn]struct{}),
		proxies:      make(map[string]*proxy),
	}
}

func (ss *session) stats() PoolStat {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return PoolStat{Total: len(ss.conns), Idle: len(ss.idle), Waiting: len(ss.waiters)}
}

// run registers the proxies and serves the control connection until it
// fails, then closes the session.
func (ss *session) run(reg proto.Register) {
	defer ss.close("control connection closed")
	ack := ss.register(reg)
	body, _ := json.Marshal(ack)
	if err := ss.ctrl.WriteFrame(proto.TypeRegisterAck, 0, body); err != nil {
		return
	}
	go ss.probeLoop()
	for {
		_ = ss.ctrl.SetReadDeadline(time.Now().Add(3 * ss.pingInterval))
		typ, _, body, err := ss.ctrl.ReadFrame()
		if err != nil {
			if ss.ctx.Err() == nil {
				ss.log.Info("control connection lost", "err", err)
			}
			return
		}
		switch typ {
		case proto.TypePing:
			if err := ss.ctrl.WriteFrame(proto.TypePong, 0, body); err != nil {
				return
			}
		case proto.TypePong:
		case proto.TypeStats:
			var st proto.ClientStats
			if err := json.Unmarshal(body, &st); err != nil {
				ss.log.Debug("bad STATS", "err", err)
				continue
			}
			ss.mu.Lock()
			ss.report, ss.reportAt = &st, time.Now()
			ss.mu.Unlock()
		default:
			ss.log.Warn("unexpected frame on the control connection", "type", proto.TypeName(typ))
			return
		}
	}
}

func (ss *session) register(reg proto.Register) proto.RegisterAck {
	var ack proto.RegisterAck
	for _, spec := range reg.Proxies {
		res := proto.RegisterResult{Name: spec.Name}
		if addr, err := ss.addProxy(spec); err != nil {
			res.Error = err.Error()
			ss.log.Warn("proxy refused", "proxy", spec.Name, "err", err)
		} else {
			res.OK, res.Listen = true, addr
			ss.log.Info("proxy listening", "proxy", spec.Name, "addr", addr, "zstd", spec.Zstd)
		}
		ack.Results = append(ack.Results, res)
	}
	return ack
}

// addProxy listens for spec on the address the server configures for the
// service of that name and returns the address it listens on.
func (ss *session) addProxy(spec proto.ProxySpec) (string, error) {
	if spec.Name == "" {
		return "", errors.New("proxy has no name")
	}
	if strings.HasPrefix(spec.Name, proto.ReservedPrefix) {
		return "", fmt.Errorf("proxy names starting with %q are reserved", proto.ReservedPrefix)
	}
	svc, ok := ss.client.service(spec.Name)
	if !ok {
		return "", fmt.Errorf("no service %q is configured for this client on the server", spec.Name)
	}
	level, err := compress.ParseLevel(spec.ZstdLevel)
	if err != nil {
		return "", err
	}
	ss.mu.Lock()
	_, dup := ss.proxies[spec.Name]
	ss.mu.Unlock()
	if dup {
		return "", fmt.Errorf("proxy %q registered twice", spec.Name)
	}
	ln, err := net.Listen("tcp", svc.Listen)
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	p := &proxy{spec: spec, addr: addr, level: level, ln: ln, stats: ss.srv.proxyStatsFor(ss.client.Name, spec.Name, port, spec.Zstd, level)}
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		_ = ln.Close()
		return "", errors.New("session closed")
	}
	ss.proxies[spec.Name] = p
	ss.mu.Unlock()
	go ss.acceptUsers(p)
	return addr, nil
}

func (ss *session) acceptUsers(p *proxy) {
	for {
		user, err := p.ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				ss.log.Warn("proxy accept failed", "proxy", p.spec.Name, "err", err)
			}
			return
		}
		go ss.handleUser(user, p)
	}
}

func (ss *session) close(reason string) {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.closed = true
	conns := make([]*workConn, 0, len(ss.conns))
	for wc := range ss.conns {
		conns = append(conns, wc)
	}
	proxies := ss.proxies
	ss.idle = nil
	ss.mu.Unlock()

	ss.cancel()
	_ = ss.ctrl.Close()
	for _, p := range proxies {
		_ = p.ln.Close()
	}
	for _, wc := range conns {
		_ = wc.Close()
	}
	ss.log.Info("session closed", "session", ss.id[:8], "reason", reason)
}

// requestConnsLocked asks the client for more work connections while users
// wait. ss.mu must be held.
func (ss *session) requestConnsLocked() {
	if time.Since(ss.lastNeed) < needConnsInterval {
		return
	}
	ss.lastNeed = time.Now()
	body, _ := json.Marshal(proto.NeedConns{Waiting: len(ss.waiters)})
	metrics.NeedConnsSent.Inc()
	go func() { _ = ss.ctrl.WriteFrame(proto.TypeNeedConns, 0, body) }()
}

// claim takes the preferred idle work connection, waiting until deadline
// for one to come back or be dialed.
func (ss *session) claim(deadline time.Time) (*workConn, error) {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return nil, errors.New("session closed")
	}
	if n := len(ss.idle); n > 0 {
		best := 0
		for i := 1; i < n; i++ {
			if stream.Preferred(ss.idle[i].Conn, ss.idle[best].Conn) {
				best = i
			}
		}
		wc := ss.idle[best]
		ss.idle[best] = ss.idle[n-1]
		ss.idle[n-1] = nil
		ss.idle = ss.idle[:n-1]
		ss.mu.Unlock()
		return wc, nil
	}
	w := &waiter{ch: make(chan *workConn, 1)}
	ss.waiters = append(ss.waiters, w)
	ss.requestConnsLocked()
	ss.mu.Unlock()
	metrics.PoolWaits.Inc()

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case wc := <-w.ch:
		return wc, nil
	case <-timer.C:
	case <-ss.ctx.Done():
	}
	ss.mu.Lock()
	for i, x := range ss.waiters {
		if x == w {
			ss.waiters = append(ss.waiters[:i], ss.waiters[i+1:]...)
			ss.mu.Unlock()
			if ss.ctx.Err() != nil {
				return nil, errors.New("session closed")
			}
			return nil, errors.New("no work connection became available")
		}
	}
	ss.mu.Unlock()
	// Handed a connection just as we gave up: take it.
	return <-w.ch, nil
}

// release makes wc available: to the oldest waiter, else to the idle set.
func (ss *session) release(wc *workConn) {
	ss.mu.Lock()
	if ss.closed || wc.Retired() {
		ss.mu.Unlock()
		_ = wc.Close()
		return
	}
	if len(ss.waiters) > 0 {
		w := ss.waiters[0]
		ss.waiters = ss.waiters[1:]
		ss.mu.Unlock()
		w.ch <- wc
		return
	}
	ss.idle = append(ss.idle, wc)
	ss.mu.Unlock()
}

// takeIdle removes wc from the idle set and reports whether it was there.
func (ss *session) takeIdle(wc *workConn) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for i, x := range ss.idle {
		if x == wc {
			ss.idle = append(ss.idle[:i], ss.idle[i+1:]...)
			return true
		}
	}
	return false
}

func (ss *session) remove(wc *workConn) {
	ss.mu.Lock()
	delete(ss.conns, wc)
	for i, x := range ss.idle {
		if x == wc {
			ss.idle = append(ss.idle[:i], ss.idle[i+1:]...)
			break
		}
	}
	ss.mu.Unlock()
}

// probeLoop pings idle work connections and closes the silent ones.
func (ss *session) probeLoop() {
	t := time.NewTicker(ss.srv.cfg.ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ss.ctx.Done():
			return
		case <-t.C:
		}
		ss.mu.Lock()
		idle := append([]*workConn(nil), ss.idle...)
		ss.mu.Unlock()
		limit := 3 * max(ss.srv.cfg.ProbeInterval, ss.pingInterval)
		for _, wc := range idle {
			if wc.SinceRecv() > limit {
				if ss.takeIdle(wc) {
					ss.log.Debug("closing silent idle connection", "seq", wc.Seq, "silent", wc.SinceRecv().Round(time.Second))
					_ = wc.Close()
				}
				continue
			}
			_ = wc.Ping()
		}
	}
}

// addWorkConn adopts a new work connection once its first frame proves the
// client holds the session keys.
func (ss *session) addWorkConn(sc *secure.Conn, path string, in ingress) {
	_ = sc.SetReadDeadline(time.Now().Add(firstFrameTimeout))
	typ, _, body, err := sc.ReadFrame()
	_ = sc.SetReadDeadline(time.Time{})
	if err != nil || typ != proto.TypePing {
		_ = sc.Close()
		return
	}
	ss.mu.Lock()
	if ss.closed || len(ss.conns) >= ss.client.MaxConns {
		full := !ss.closed
		ss.mu.Unlock()
		if full {
			ss.log.Warn("refusing work connection over max_conns", "max_conns", ss.client.MaxConns)
		}
		_ = sc.Close()
		return
	}
	ss.seq++
	wc := &workConn{Conn: stream.NewConn(sc, ss.seq, path), sess: ss, in: in}
	ss.srv.countWorkAccept(ss.client.Name, path, in)
	ss.conns[wc] = struct{}{}
	ss.lastNeed = time.Time{} // a new connection: allow the next NEED_CONNS at once
	ss.mu.Unlock()
	wc.HandleConnFrame(typ, body) // answer the PING
	go wc.run()
	ss.release(wc)
}

func (ss *session) handleUser(user net.Conn, p *proxy) {
	p.stats.userStart()
	if err := ss.openStream(user, p); err != nil {
		p.stats.userEnd()
		if errors.Is(err, errRefused) {
			p.stats.Refused.Add(1)
		} else {
			p.stats.Unplaced.Add(1)
		}
		ss.log.Warn("refusing user connection", "proxy", p.spec.Name, "user", user.RemoteAddr().String(), "err", err)
		_ = user.Close()
	}
}

// errRefused reports that the client could not reach the proxy's target.
var errRefused = errors.New("the client could not reach the target")

// openStream places user on a work connection, retrying on other
// connections until OpenTimeout. On success the stream runs on the work
// connection's goroutine, which owns user from then on.
func (ss *session) openStream(user net.Conn, p *proxy) error {
	start := time.Now()
	deadline := start.Add(ss.srv.cfg.OpenTimeout)
	for {
		wc, err := ss.claim(deadline)
		if err != nil {
			metrics.PoolTimeouts.Inc()
			return err
		}
		switch wc.open(user, p, start) {
		case openOK:
			return nil
		case openRefused:
			return errRefused
		case openRetry:
			if time.Now().After(deadline) {
				metrics.PoolTimeouts.Inc()
				return errors.New("no work connection answered in time")
			}
		}
	}
}
