package server

import (
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// ingress is where a work connection reached the server: the listener,
// and for httpupgrade the Host of the upgrade request.
type ingress struct {
	listener string
	host     string
}

type workKey struct {
	client, path string
	in           ingress
}

type proxyKey struct {
	client, proxy string
	port          int
	zstd          string // the level, or "off"
}

// proxyStats counts one proxy's user connections and streams. It is kept by
// the server across sessions, so its counters do not reset when the client
// reconnects. All methods accept a nil receiver, which internal proxies use.
type proxyStats struct {
	key proxyKey

	Active   atomic.Int64 // user connections being placed or relayed
	Accepted atomic.Int64
	Opened   atomic.Int64 // placed on a work connection
	Refused  atomic.Int64 // the client could not reach the target
	Unplaced atomic.Int64 // no work connection answered in time
	Stream   stream.Stats
}

func (p *proxyStats) userStart() {
	if p != nil {
		p.Active.Add(1)
		p.Accepted.Add(1)
	}
}

func (p *proxyStats) userEnd() {
	if p != nil {
		p.Active.Add(-1)
	}
}

func (s *Server) proxyStatsFor(client string, spec proto.ProxySpec, level compress.Level) *proxyStats {
	k := proxyKey{client: client, proxy: spec.Name, port: spec.RemotePort, zstd: "off"}
	if spec.Zstd {
		k.zstd = level.String()
	}
	s.statMu.Lock()
	defer s.statMu.Unlock()
	p := s.proxyStats[k]
	if p == nil {
		p = &proxyStats{key: k}
		s.proxyStats[k] = p
	}
	return p
}

func (s *Server) countWorkAccept(client, path string, in ingress) {
	k := workKey{client: client, path: path, in: in}
	s.statMu.Lock()
	c := s.workAccepts[k]
	if c == nil {
		c = new(atomic.Int64)
		s.workAccepts[k] = c
	}
	s.statMu.Unlock()
	c.Add(1)
}

// Collector returns the collector of the server's per-client series and of
// what connected clients report. Register it with metrics.NewRegistry.
func (s *Server) Collector() prometheus.Collector { return (*collector)(s) }

type collector Server

func desc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(name, help, labels, nil)
}

var (
	dClientConnected = desc("qt_server_client_connected", "1 when the configured client has a session.", "client")
	dWorkConns       = desc("qt_server_work_conns",
		"Work connections at the server per client, client path, ingress listener, upgrade Host and state (idle or busy).",
		"client", "path", "ingress", "host", "state")
	dWorkAccepted = desc("qt_server_work_conns_accepted_total",
		"Work connections adopted per client, client path, ingress listener and upgrade Host.",
		"client", "path", "ingress", "host")
	dUsersWaiting = desc("qt_server_users_waiting", "User connections waiting for a work connection.", "client")
	dUserConns    = desc("qt_server_user_conns",
		"User connections being placed or relayed, per proxy and its public port.", "client", "proxy", "port")
	dUserConnsTotal = desc("qt_server_user_conns_total",
		"User connections per proxy by result: opened, refused by the client, or unplaced for lack of a work connection.",
		"client", "proxy", "port", "result")
	dProxyBytes = desc("qt_server_proxy_bytes_total",
		"Bytes of user data per proxy, before compression; dir is to_client or from_client.",
		"client", "proxy", "port", "dir")
	dZstdRaw = desc("qt_zstd_raw_bytes_total",
		"Uncompressed bytes of the streams of proxies with zstd on, as seen by the server.",
		"client", "proxy", "level", "dir")
	dZstdWire = desc("qt_zstd_wire_bytes_total",
		"Compressed bytes of the streams of proxies with zstd on. The ratio is raw over wire.",
		"client", "proxy", "level", "dir")
	dZstdSeconds = desc("qt_zstd_codec_seconds_total",
		"Time the server spent in zstd for a proxy: encode for to_client, decode for from_client.",
		"client", "proxy", "level", "op")

	dStatsAge   = desc("qt_client_stats_age_seconds", "Time since the client's last STATS report.", "client")
	dClientInfo = desc("qt_client_info", "The client's build version, from its STATS report.", "client", "version")
	dStart      = desc("qt_client_start_time_seconds", "When the client process started, Unix time.", "client")
	dCPU        = desc("qt_client_process_cpu_seconds_total", "User and system CPU time of the client process.", "client")
	dRSS        = desc("qt_client_process_resident_memory_bytes", "Resident memory of the client process; Linux only.", "client")
	dThreads    = desc("qt_client_process_threads", "OS threads of the client process; Linux only.", "client")
	dGoTotal    = desc("qt_client_go_memory_total_bytes", "Memory the client's Go runtime has mapped.", "client")
	dHeap       = desc("qt_client_go_heap_objects_bytes", "Bytes of live and not yet swept heap objects in the client.", "client")
	dHeapGoal   = desc("qt_client_go_heap_goal_bytes", "The client's heap size goal for the next GC.", "client")
	dStack      = desc("qt_client_go_stack_bytes", "Goroutine stack memory of the client.", "client")
	dGoroutines = desc("qt_client_go_goroutines", "Goroutines in the client.", "client")
	dAllocBytes = desc("qt_client_go_alloc_bytes_total", "Bytes allocated on the client's heap.", "client")
	dAllocObjs  = desc("qt_client_go_alloc_objects_total", "Objects allocated on the client's heap.", "client")
	dGCCycles   = desc("qt_client_go_gc_cycles_total", "GC cycles completed in the client.", "client")
	dGCCPU      = desc("qt_client_go_gc_cpu_seconds_total", "Estimated CPU time the client spent in GC.", "client")
	dCEnc       = desc("qt_client_zstd_encoders", "zstd encoders in the client by state.", "client", "state")
	dCDec       = desc("qt_client_zstd_decoders", "zstd decoders in the client by state.", "client", "state")
	dCEncNew    = desc("qt_client_zstd_encoders_created_total", "zstd encoders the client built.", "client")
	dCDecNew    = desc("qt_client_zstd_decoders_created_total", "zstd decoders the client built.", "client")
	dCZstdSec   = desc("qt_client_zstd_codec_seconds_total",
		"Time the client spent in zstd for a proxy: encode for from_client, decode for to_client.",
		"client", "proxy", "op")
	dCWork = desc("qt_client_work_conns",
		"Work connections per client path as the client counts them; state is idle, busy or dialing.",
		"client", "path", "state")
	dCDialFail  = desc("qt_client_dial_failures_total", "Work connection dials that failed, per client path.", "client", "path")
	dCLocalFail = desc("qt_client_local_dial_failures_total", "Dials of a proxy's local service that failed.", "client", "proxy")
)

var allDescs = []*prometheus.Desc{
	dClientConnected, dWorkConns, dWorkAccepted, dUsersWaiting, dUserConns, dUserConnsTotal,
	dProxyBytes, dZstdRaw, dZstdWire, dZstdSeconds,
	dStatsAge, dClientInfo, dStart, dCPU, dRSS, dThreads, dGoTotal, dHeap, dHeapGoal, dStack,
	dGoroutines, dAllocBytes, dAllocObjs, dGCCycles, dGCCPU, dCEnc, dCDec, dCEncNew, dCDecNew,
	dCZstdSec, dCWork, dCDialFail, dCLocalFail,
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range allDescs {
		ch <- d
	}
}

// sessionView is what one scrape needs from a session.
type sessionView struct {
	client   string
	waiting  int
	work     map[workKey][2]int // idle, busy
	report   *proto.ClientStats
	reportAt time.Time
}

func (ss *session) view() sessionView {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	v := sessionView{client: ss.client.Name, waiting: len(ss.waiters), work: map[workKey][2]int{},
		report: ss.report, reportAt: ss.reportAt}
	idle := make(map[*workConn]bool, len(ss.idle))
	for _, wc := range ss.idle {
		idle[wc] = true
	}
	for wc := range ss.conns {
		k := workKey{client: v.client, path: wc.Path, in: wc.in}
		n := v.work[k]
		if idle[wc] {
			n[0]++
		} else {
			n[1]++
		}
		v.work[k] = n
	}
	return v
}

// sampleKey identifies one series of a scrape. Values that land on the same
// series are summed: a proxy registered again with another level or port,
// or two clients sharing a name, must not make the scrape fail.
type sampleKey struct {
	d      *prometheus.Desc
	t      prometheus.ValueType
	n      int
	labels [5]string
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	s := (*Server)(c)
	acc := map[sampleKey]float64{}
	var order []sampleKey
	add := func(t prometheus.ValueType) emit {
		return func(d *prometheus.Desc, v float64, l ...string) {
			k := sampleKey{d: d, t: t, n: len(l)}
			copy(k.labels[:], l)
			if _, ok := acc[k]; !ok {
				order = append(order, k)
			}
			acc[k] += v
		}
	}
	gauge, counter := add(prometheus.GaugeValue), add(prometheus.CounterValue)
	defer func() {
		for _, k := range order {
			ch <- prometheus.MustNewConstMetric(k.d, k.t, acc[k], k.labels[:k.n]...)
		}
	}()

	s.mu.Lock()
	sessions := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	connected := map[string]bool{}
	for _, ss := range sessions {
		connected[ss.client.Name] = true
	}
	for _, cl := range s.cfg.Clients {
		v := 0.0
		if connected[cl.Name] {
			v = 1
		}
		gauge(dClientConnected, v, cl.Name)
	}
	reported := map[string]bool{}

	for _, ss := range sessions {
		v := ss.view()
		gauge(dUsersWaiting, float64(v.waiting), v.client)
		for k, n := range v.work {
			gauge(dWorkConns, float64(n[0]), k.client, k.path, k.in.listener, k.in.host, "idle")
			gauge(dWorkConns, float64(n[1]), k.client, k.path, k.in.listener, k.in.host, "busy")
		}
		if v.report != nil && !reported[v.client] {
			reported[v.client] = true
			collectReport(gauge, counter, v.client, v.report, time.Since(v.reportAt))
		}
	}

	s.statMu.Lock()
	accepts := make(map[workKey]int64, len(s.workAccepts))
	for k, n := range s.workAccepts {
		accepts[k] = n.Load()
	}
	proxies := make([]*proxyStats, 0, len(s.proxyStats))
	for _, p := range s.proxyStats {
		proxies = append(proxies, p)
	}
	s.statMu.Unlock()
	for k, n := range accepts {
		counter(dWorkAccepted, float64(n), k.client, k.path, k.in.listener, k.in.host)
	}
	for _, p := range proxies {
		k := p.key
		port := strconv.Itoa(k.port)
		gauge(dUserConns, float64(p.Active.Load()), k.client, k.proxy, port)
		counter(dUserConnsTotal, float64(p.Opened.Load()), k.client, k.proxy, port, "opened")
		counter(dUserConnsTotal, float64(p.Refused.Load()), k.client, k.proxy, port, "refused")
		counter(dUserConnsTotal, float64(p.Unplaced.Load()), k.client, k.proxy, port, "unplaced")
		st := &p.Stream
		// The server's local side is the user: what it sends goes to the
		// client.
		counter(dProxyBytes, float64(st.RawSent.Load()), k.client, k.proxy, port, "to_client")
		counter(dProxyBytes, float64(st.RawReceived.Load()), k.client, k.proxy, port, "from_client")
		if k.zstd == "off" {
			continue
		}
		counter(dZstdRaw, float64(st.RawSent.Load()), k.client, k.proxy, k.zstd, "to_client")
		counter(dZstdRaw, float64(st.RawReceived.Load()), k.client, k.proxy, k.zstd, "from_client")
		counter(dZstdWire, float64(st.WireSent.Load()), k.client, k.proxy, k.zstd, "to_client")
		counter(dZstdWire, float64(st.WireReceived.Load()), k.client, k.proxy, k.zstd, "from_client")
		counter(dZstdSeconds, time.Duration(st.EncodeNanos.Load()).Seconds(), k.client, k.proxy, k.zstd, "encode")
		counter(dZstdSeconds, time.Duration(st.DecodeNanos.Load()).Seconds(), k.client, k.proxy, k.zstd, "decode")
	}
}

type emit func(d *prometheus.Desc, v float64, l ...string)

func collectReport(gauge, counter emit, client string, r *proto.ClientStats, age time.Duration) {
	gauge(dStatsAge, age.Seconds(), client)
	version := r.Version
	if version == "" {
		version = "unknown"
	}
	gauge(dClientInfo, 1, client, version)
	if r.StartTime > 0 {
		gauge(dStart, float64(r.StartTime), client)
	}
	p := r.Process
	counter(dCPU, p.CPUSeconds, client)
	if p.RSSBytes > 0 {
		gauge(dRSS, float64(p.RSSBytes), client)
	}
	if p.Threads > 0 {
		gauge(dThreads, float64(p.Threads), client)
	}
	gauge(dGoTotal, float64(p.GoTotalBytes), client)
	gauge(dHeap, float64(p.HeapObjectsBytes), client)
	gauge(dHeapGoal, float64(p.HeapGoalBytes), client)
	gauge(dStack, float64(p.StackBytes), client)
	gauge(dGoroutines, float64(p.Goroutines), client)
	counter(dAllocBytes, float64(p.AllocBytes), client)
	counter(dAllocObjs, float64(p.AllocObjects), client)
	counter(dGCCycles, float64(p.GCCycles), client)
	counter(dGCCPU, p.GCCPUSeconds, client)

	z := r.Zstd
	gauge(dCEnc, float64(z.EncodersActive), client, "active")
	gauge(dCEnc, float64(z.EncodersIdle), client, "idle")
	gauge(dCDec, float64(z.DecodersActive), client, "active")
	gauge(dCDec, float64(z.DecodersIdle), client, "idle")
	counter(dCEncNew, float64(z.EncodersCreated), client)
	counter(dCDecNew, float64(z.DecodersCreated), client)

	for _, px := range r.Proxies {
		counter(dCZstdSec, px.EncodeSeconds, client, px.Name, "encode")
		counter(dCZstdSec, px.DecodeSeconds, client, px.Name, "decode")
		counter(dCLocalFail, float64(px.LocalDialFailures), client, px.Name)
	}
	for _, pa := range r.Paths {
		gauge(dCWork, float64(pa.Idle), client, pa.Name, "idle")
		gauge(dCWork, float64(max(pa.Total-pa.Idle, 0)), client, pa.Name, "busy")
		gauge(dCWork, float64(pa.Dialing), client, pa.Name, "dialing")
		counter(dCDialFail, float64(pa.DialFailures), client, pa.Name)
	}
}
