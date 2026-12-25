package client

import (
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// pool keeps one path's work connections. The client builds the pool and
// the server consumes it, so the client tracks each connection's state
// itself: busy from the OPEN it receives until the stream ends.
type pool struct {
	ss   *session
	path *Path
	log  *slog.Logger
	kick chan struct{}

	mu       sync.Mutex
	conns    map[*cwork]struct{}
	dialing  int
	seq      uint64
	failures int       // consecutive dial failures
	nextDial time.Time // backoff after failures
}

type cwork struct {
	*stream.Conn
	pool *pool

	// Guarded by pool.mu.
	idle      bool // available for the next stream
	busy      bool // a stream is running
	idleSince time.Time
	retiring  bool
	retiredAt time.Time
	lifetime  time.Duration // 0 without a limit
}

func newPool(ss *session, p *Path) *pool {
	return &pool{
		ss:    ss,
		path:  p,
		log:   ss.c.log.With("path", p.Name),
		kick:  make(chan struct{}, 1),
		conns: make(map[*cwork]struct{}),
	}
}

func (p *pool) opts() *PoolOptions { return &p.ss.c.cfg.Pool }

func (p *pool) stat() PathStat {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := PathStat{Total: len(p.conns), Dialing: p.dialing, Failures: p.failures}
	for w := range p.conns {
		if w.idle {
			st.Idle++
		}
	}
	return st
}

func (p *pool) dialingCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dialing
}

// healthier reports whether p is a better place for extra connections than
// q: fewer recent dial failures, then a lower idle round-trip time.
func (p *pool) healthier(q *pool) bool {
	pf, pr, pok := p.health()
	qf, qr, qok := q.health()
	switch {
	case pf != qf:
		return pf < qf
	case pok != qok:
		return pok
	default:
		return pr < qr
	}
}

func (p *pool) health() (failures int, rtt time.Duration, measured bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for w := range p.conns {
		if r, ok := w.SRTT(); ok && (!measured || r < rtt) {
			rtt, measured = r, true
		}
	}
	return p.failures, rtt, measured
}

func (p *pool) signal() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// maintain runs the pool until the session ends: it keeps EnsureIdle idle
// connections, pings idle ones, and retires connections by idle time and
// age, never interrupting a stream.
func (p *pool) maintain() {
	o := p.opts()
	check := time.NewTicker(o.CheckInterval)
	defer check.Stop()
	ping := time.NewTicker(o.PingInterval)
	defer ping.Stop()
	p.ensure()
	for {
		select {
		case <-p.ss.ctx.Done():
			return
		case <-p.kick:
			p.ensure()
		case <-ping.C:
			p.pingIdle()
			p.ensure()
		case <-check.C:
			p.cleanup()
			p.ensure()
		}
	}
}

func (p *pool) ensure() {
	o := p.opts()
	p.mu.Lock()
	idle := 0
	for w := range p.conns {
		if w.idle {
			idle++
		}
	}
	need := p.path.EnsureIdle - idle - p.dialing
	if o.CreateRate > 0 {
		need = min(need, o.CreateRate)
	}
	backoff := time.Now().Before(p.nextDial)
	p.mu.Unlock()
	if need > 0 && !backoff {
		p.dialN(need)
	}
}

// dialN starts dialing n connections, as far as MaxConns allows.
func (p *pool) dialN(n int) {
	for range n {
		if !p.ss.reserve() {
			return
		}
		p.mu.Lock()
		p.dialing++
		p.mu.Unlock()
		go p.dialOne()
	}
}

func (p *pool) dialOne() {
	sc, _, err := p.ss.c.handshake(p.ss.ctx, p.path, proto.RoleWork, p.ss.id)
	var conn *stream.Conn
	if err == nil {
		// The first frame proves to the server that we hold the session
		// keys; until it arrives the server does not use the connection.
		conn = stream.NewConn(sc, 0, p.path.Name)
		if err = conn.Ping(); err != nil {
			_ = sc.Close()
		}
	}
	p.mu.Lock()
	p.dialing--
	if err != nil {
		p.failures++
		p.ss.c.dialFails[p.path.Name].Add(1)
		p.nextDial = time.Now().Add(min(time.Duration(1<<min(p.failures, 5))*time.Second, maxBackoff))
		p.mu.Unlock()
		p.ss.unreserve()
		if p.ss.ctx.Err() == nil {
			p.log.Warn("work connection dial failed", "err", err, "failures", p.failures)
		}
		return
	}
	p.failures, p.nextDial = 0, time.Time{}
	if p.ss.ctx.Err() != nil {
		p.mu.Unlock()
		_ = sc.Close()
		p.ss.unreserve()
		return
	}
	p.seq++
	conn.Seq = p.seq
	w := &cwork{Conn: conn, pool: p, idle: true, idleSince: time.Now()}
	if o := p.opts(); o.MaxLifetime > 0 {
		w.lifetime = jitteredLifetime(o.MaxLifetime, o.LifetimeJitter)
	}
	p.conns[w] = struct{}{}
	p.mu.Unlock()
	go w.run()
}

func jitteredLifetime(lifetime, jitter time.Duration) time.Duration {
	if jitter > 0 {
		lifetime += rand.N(2*jitter+1) - jitter
	}
	return max(lifetime, time.Second)
}

func (p *pool) markBusy(w *cwork) {
	p.mu.Lock()
	w.idle, w.busy = false, true
	p.mu.Unlock()
	p.signal()
}

// markIdle returns w to the pool after a stream, and reports false when w
// is to be closed instead.
func (p *pool) markIdle(w *cwork) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.busy = false
	if w.retiring || p.opts().DisableReuse || p.ss.ctx.Err() != nil {
		return false
	}
	w.idle, w.idleSince = true, time.Now()
	return true
}

// takeIdle removes w from service if it is idle, for the reader to close.
func (p *pool) takeIdle(w *cwork) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.busy {
		return false
	}
	w.idle = false
	return true
}

func (p *pool) remove(w *cwork) {
	p.mu.Lock()
	_, ok := p.conns[w]
	delete(p.conns, w)
	p.mu.Unlock()
	if ok {
		p.ss.unreserve()
		p.signal()
	}
}

func (p *pool) closeAll() {
	p.mu.Lock()
	conns := make([]*cwork, 0, len(p.conns))
	for w := range p.conns {
		conns = append(conns, w)
	}
	p.mu.Unlock()
	for _, w := range conns {
		_ = w.Close()
	}
}

func (p *pool) pingIdle() {
	limit := 3 * p.opts().PingInterval
	p.mu.Lock()
	var idle, dead []*cwork
	for w := range p.conns {
		if !w.idle {
			continue
		}
		if w.SinceRecv() > limit {
			w.idle = false
			dead = append(dead, w)
		} else {
			idle = append(idle, w)
		}
	}
	p.mu.Unlock()
	for _, w := range dead {
		p.log.Debug("closing silent idle connection", "seq", w.Seq, "silent", w.SinceRecv().Round(time.Second))
		_ = w.Close()
	}
	for _, w := range idle {
		_ = w.Ping()
	}
}

// retireLocked takes w out of service and asks the server to close it.
// p.mu must be held.
func (p *pool) retireLocked(w *cwork, reason string) {
	w.idle, w.retiring, w.retiredAt = false, true, time.Now()
	p.log.Debug("retiring connection", "seq", w.Seq, "reason", reason, "age", time.Since(w.CreatedAt).Round(time.Second))
	go func() { _ = w.Retire() }()
}

// cleanup retires idle connections past their lifetime or idle for longer
// than IdleTimeout, keeping the preferred max(MinIdle, EnsureIdle) of the
// latter, and closes retired connections the server left open.
func (p *pool) cleanup() {
	o := p.opts()
	now := time.Now()
	keep := max(o.MinIdle, p.path.EnsureIdle)
	p.mu.Lock()
	var expired []*cwork
	fresh := 0
	var stale []*cwork
	for w := range p.conns {
		switch {
		case w.retiring:
			if !w.busy && now.Sub(w.retiredAt) > retireGrace {
				stale = append(stale, w)
			}
		case !w.idle:
		case w.lifetime > 0 && now.Sub(w.CreatedAt) > w.lifetime:
			p.retireLocked(w, "max_lifetime")
		case now.Sub(w.idleSince) > o.IdleTimeout:
			expired = append(expired, w)
		default:
			fresh++
		}
	}
	slices.SortFunc(expired, func(a, b *cwork) int {
		if stream.Preferred(a.Conn, b.Conn) {
			return -1
		}
		if stream.Preferred(b.Conn, a.Conn) {
			return 1
		}
		return 0
	})
	protected := min(max(keep-fresh, 0), len(expired))
	for _, w := range expired[:protected] {
		w.idleSince = now
	}
	for _, w := range expired[protected:] {
		p.retireLocked(w, "idle_timeout")
	}
	p.mu.Unlock()
	for _, w := range stale {
		_ = w.Close()
	}
}

// run reads w until it fails, serving each OPEN on this goroutine.
func (w *cwork) run() {
	p := w.pool
	log := p.log.With("seq", w.Seq)
	defer func() {
		_ = w.Close()
		w.Release()
		p.remove(w)
	}()
	var last uint32
	for {
		typ, serial, body, err := w.ReadFrame()
		if err != nil {
			return
		}
		if w.HandleConnFrame(typ, body) {
			if typ == proto.TypeRetire && p.takeIdle(w) {
				return
			}
			continue
		}
		switch typ {
		case proto.TypeOpen:
			if serial != last+1 {
				log.Warn("OPEN out of sequence", "serial", serial, "last", last)
				return
			}
			last = serial
			p.markBusy(w)
			var ob proto.OpenBody
			if err := ob.Unmarshal(body); err != nil {
				log.Warn("bad OPEN", "err", err)
				return
			}
			if !w.serve(serial, ob, log) {
				return
			}
			if !p.markIdle(w) {
				return
			}
		case proto.TypeRST:
			if serial == last {
				continue // a late abort of the stream that just ended
			}
			log.Warn("RST for an unknown stream", "serial", serial)
			return
		default:
			log.Warn("unexpected frame on an idle connection", "type", proto.TypeName(typ))
			return
		}
	}
}

// serve answers one OPEN and runs its stream, and reports whether w may be
// reused.
func (w *cwork) serve(serial uint32, ob proto.OpenBody, log *slog.Logger) bool {
	p := w.pool
	px := p.ss.c.proxies[ob.Proxy]
	status := proto.AckOK
	var local interface {
		Close() error
	}
	var relayLocal = func() stream.Result { return stream.Result{} }
	if ob.Proxy == proto.PprofProxy && p.ss.c.cfg.RemotePprof {
		lc, err := p.ss.c.dialPprof()
		if err != nil {
			status = proto.AckDialFailed
		} else {
			local = lc
			relayLocal = func() stream.Result { return stream.Relay(w.Conn, serial, lc, p.ss.c.cfg.Stream) }
		}
	} else if px == nil {
		status = proto.AckNoProxy
		log.Warn("OPEN for an unknown proxy", "proxy", ob.Proxy)
	} else if px.Socks != nil {
		// The session runs inside the stream: the user's SOCKS5 handshake
		// arrives as stream data, so the stream is accepted at once.
		pc := p.ss.c.proxyStats[px.Name]
		lc := px.Socks.Serve(p.ss.ctx, func(target string, err error) {
			if err != nil {
				pc.localFails.Add(1)
				log.Debug("socks5 connect failed", "proxy", px.Name, "target", target, "err", err)
			} else {
				log.Debug("socks5 connected", "proxy", px.Name, "target", target)
			}
		})
		local = lc
		opts := p.ss.c.cfg.Stream
		opts.Zstd, opts.Level = px.Zstd, px.ZstdLevel
		opts.Stats = &pc.stream
		relayLocal = func() stream.Result { return stream.Relay(w.Conn, serial, lc, opts) }
	} else {
		pc := p.ss.c.proxyStats[px.Name]
		lc, err := p.ss.dialLocal(p.ss.ctx, px)
		if err != nil {
			pc.localFails.Add(1)
			status = proto.AckDialFailed
			log.Warn("local dial failed", "proxy", px.Name, "local", px.Local, "err", err)
		} else {
			local = lc
			opts := p.ss.c.cfg.Stream
			opts.Zstd, opts.Level = px.Zstd, px.ZstdLevel
			opts.Stats = &pc.stream
			relayLocal = func() stream.Result { return stream.Relay(w.Conn, serial, lc, opts) }
		}
	}
	if err := w.WriteFrame(proto.TypeOpenAck, serial, []byte{status}); err != nil {
		if local != nil {
			_ = local.Close()
		}
		return false
	}
	if status != proto.AckOK {
		metrics.StreamsFailed.Inc()
		return w.awaitTerminal(serial)
	}
	metrics.StreamsOpened.Inc()
	res := relayLocal()
	metrics.BytesSent.Add(res.Sent)
	metrics.BytesReceived.Add(res.Received)
	if res.Aborted {
		metrics.StreamsAborted.Inc()
	}
	if !res.Reusable {
		metrics.ConnsBroken.Inc()
		log.Debug("connection not reusable after stream", "err", res.Err)
	}
	return res.Reusable
}

// awaitTerminal waits for the server to end a stream we refused, discarding
// any data it sent before it saw the refusal.
func (w *cwork) awaitTerminal(serial uint32) bool {
	o := w.pool.ss.c.cfg.Stream
	timeout, budget := o.DrainTimeout, o.DrainBytes
	if timeout <= 0 {
		timeout = stream.DefaultDrainTimeout
	}
	if budget <= 0 {
		budget = stream.DefaultDrainBytes
	}
	_ = w.SetReadDeadline(time.Now().Add(timeout))
	defer w.SetReadDeadline(time.Time{})
	var drained int64
	for {
		typ, s, body, err := w.ReadFrame()
		if err != nil {
			return false
		}
		if w.HandleConnFrame(typ, body) {
			continue
		}
		if s != serial {
			return false
		}
		switch typ {
		case proto.TypeData:
			if drained += int64(len(body)); drained > budget {
				return false
			}
		case proto.TypeEOF, proto.TypeRST:
			return true
		default:
			return false
		}
	}
}
