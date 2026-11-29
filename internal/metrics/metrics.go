// Package metrics keeps the process-wide counters of the tunnel and serves
// them, with whatever collectors the server adds, in the Prometheus format.
//
// Only the server serves metrics. The client counts the same events, but
// reports its state to the server in STATS frames instead of listening on a
// port of its own.
package metrics

import (
	"net/http"
	"net/http/pprof"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
)

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Int64 }

func (c *Counter) Add(n int64) { c.v.Add(n) }
func (c *Counter) Inc()        { c.v.Add(1) }
func (c *Counter) Load() int64 { return c.v.Load() }

// Histogram counts observations in fixed buckets of seconds.
type Histogram struct {
	bounds  []float64
	buckets []atomic.Int64 // cumulative: bucket i counts observations <= bounds[i]
	count   atomic.Int64
	sumNs   atomic.Int64
}

func newHistogram(bounds ...float64) *Histogram {
	return &Histogram{bounds: bounds, buckets: make([]atomic.Int64, len(bounds))}
}

// Observe records one duration.
func (h *Histogram) Observe(d time.Duration) {
	s := d.Seconds()
	for i, b := range h.bounds {
		if s <= b {
			h.buckets[i].Add(1)
		}
	}
	h.count.Add(1)
	h.sumNs.Add(int64(d))
}

// Process-wide series.
var (
	HandshakeOK        Counter
	HandshakeFailed    Counter
	StreamsOpened      Counter
	StreamsFailed      Counter // OPEN not acknowledged with OK
	StreamsAborted     Counter // ended with RST on either direction
	ConnsReused        Counter // streams placed on a connection that carried one before
	ConnsBroken        Counter // connections closed after a stream instead of reused
	PoolWaits          Counter // streams that waited for a work connection
	PoolTimeouts       Counter // user connections refused for lack of a work connection
	NeedConnsSent      Counter
	BytesSent          Counter // read from local sockets, before compression
	BytesReceived      Counter // written to local sockets, after decompression
	OpenLatency        = newHistogram(.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5)
	HTTPUpgradeRejects Counter
)

// NewRegistry returns a registry with this process's Go runtime and process
// collectors, the counters above, the zstd codec counts, and extra.
func NewRegistry(extra ...prometheus.Collector) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		// The default Go collector reads runtime/metrics, without stopping
		// the world.
		collectors.NewGoCollector(),
		counters{},
		zstdCollector{},
	)
	reg.MustRegister(extra...)
	return reg
}

type counterDef struct {
	desc *prometheus.Desc
	c    *Counter
}

func def(name, help string, c *Counter) counterDef {
	return counterDef{prometheus.NewDesc(name, help, nil, nil), c}
}

var (
	counterDefs = []counterDef{
		def("qt_handshakes_ok_total", "Noise handshakes completed.", &HandshakeOK),
		def("qt_handshakes_failed_total", "Noise handshakes failed or rejected.", &HandshakeFailed),
		def("qt_streams_opened_total", "Streams opened.", &StreamsOpened),
		def("qt_streams_failed_total", "Streams whose OPEN was refused or timed out.", &StreamsFailed),
		def("qt_streams_aborted_total", "Streams ended with RST.", &StreamsAborted),
		def("qt_conns_reused_total", "Streams placed on a connection that carried a stream before.", &ConnsReused),
		def("qt_conns_broken_total", "Work connections closed after a stream instead of reused.", &ConnsBroken),
		def("qt_pool_waits_total", "Streams that waited for a work connection.", &PoolWaits),
		def("qt_pool_timeouts_total", "User connections refused for lack of a work connection.", &PoolTimeouts),
		def("qt_need_conns_sent_total", "NEED_CONNS requests sent to clients.", &NeedConnsSent),
		def("qt_bytes_sent_total", "Stream bytes read from local sockets.", &BytesSent),
		def("qt_bytes_received_total", "Stream bytes written to local sockets.", &BytesReceived),
		def("qt_httpupgrade_rejects_total", "HTTP requests that did not match the upgrade.", &HTTPUpgradeRejects),
	}
	openLatencyDesc = prometheus.NewDesc("qt_open_latency_seconds",
		"Time from a user connection to its OPEN_ACK.", nil, nil)
)

type counters struct{}

func (counters) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range counterDefs {
		ch <- d.desc
	}
	ch <- openLatencyDesc
}

func (counters) Collect(ch chan<- prometheus.Metric) {
	for _, d := range counterDefs {
		ch <- prometheus.MustNewConstMetric(d.desc, prometheus.CounterValue, float64(d.c.Load()))
	}
	h := OpenLatency
	buckets := make(map[float64]uint64, len(h.bounds))
	for i, b := range h.bounds {
		buckets[b] = uint64(h.buckets[i].Load())
	}
	ch <- prometheus.MustNewConstHistogram(openLatencyDesc, uint64(h.count.Load()),
		time.Duration(h.sumNs.Load()).Seconds(), buckets)
}

var (
	zstdEncodersDesc = prometheus.NewDesc("qt_zstd_encoders",
		"zstd encoders by level and state: active in a stream, or idle in the pool. Each holds about 1.3 MiB.",
		[]string{"level", "state"}, nil)
	zstdDecodersDesc = prometheus.NewDesc("qt_zstd_decoders",
		"zstd decoders by state: active in a stream, or idle in the pool.",
		[]string{"state"}, nil)
	zstdEncodersCreatedDesc = prometheus.NewDesc("qt_zstd_encoders_created_total",
		"zstd encoders built because none was idle in the pool.", []string{"level"}, nil)
	zstdDecodersCreatedDesc = prometheus.NewDesc("qt_zstd_decoders_created_total",
		"zstd decoders built because none was idle in the pool.", nil, nil)
)

type zstdCollector struct{}

func (zstdCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- zstdEncodersDesc
	ch <- zstdDecodersDesc
	ch <- zstdEncodersCreatedDesc
	ch <- zstdDecodersCreatedDesc
}

func (zstdCollector) Collect(ch chan<- prometheus.Metric) {
	st := compress.ReadStats()
	for _, e := range st.Encoders {
		l := e.Level.String()
		ch <- prometheus.MustNewConstMetric(zstdEncodersDesc, prometheus.GaugeValue, float64(e.Active), l, "active")
		ch <- prometheus.MustNewConstMetric(zstdEncodersDesc, prometheus.GaugeValue, float64(e.Idle), l, "idle")
		ch <- prometheus.MustNewConstMetric(zstdEncodersCreatedDesc, prometheus.CounterValue, float64(e.Created), l)
	}
	ch <- prometheus.MustNewConstMetric(zstdDecodersDesc, prometheus.GaugeValue, float64(st.DecActive), "active")
	ch <- prometheus.MustNewConstMetric(zstdDecodersDesc, prometheus.GaugeValue, float64(st.DecIdle), "idle")
	ch <- prometheus.MustNewConstMetric(zstdDecodersCreatedDesc, prometheus.CounterValue, float64(st.DecCreated))
}

// Handler serves reg at /metrics and, when withPprof, this process's
// profiles at /debug/pprof/. Profiles are taken only when requested; the
// memory profile keeps the runtime's default sampling rate.
func Handler(reg *prometheus.Registry, withPprof bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	if withPprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	return mux
}
