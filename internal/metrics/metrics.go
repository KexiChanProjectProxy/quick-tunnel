// Package metrics keeps the process's counters and serves them in the
// Prometheus text format. It has no dependencies; the set of series is small
// and fixed.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"net/http/pprof"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Int64 }

func (c *Counter) Add(n int64) { c.v.Add(n) }
func (c *Counter) Inc()        { c.v.Add(1) }
func (c *Counter) Load() int64 { return c.v.Load() }

// Histogram counts observations in fixed buckets of seconds.
type Histogram struct {
	bounds  []float64
	buckets []atomic.Int64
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

// Process-wide series. Labels are kept out to keep this small; per-client
// pool state is exported through gauge callbacks.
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

// GaugeFunc reports labelled values when metrics are scraped.
type GaugeFunc func() []Sample

// Sample is one labelled value.
type Sample struct {
	Labels map[string]string
	Value  float64
}

var (
	gaugeMu sync.Mutex
	gauges  = map[string]gaugeEntry{}
)

type gaugeEntry struct {
	help string
	fn   GaugeFunc
}

// RegisterGauge adds or replaces a gauge.
func RegisterGauge(name, help string, fn GaugeFunc) {
	gaugeMu.Lock()
	gauges[name] = gaugeEntry{help, fn}
	gaugeMu.Unlock()
}

// Write writes every series in the Prometheus text format.
func Write(w io.Writer) {
	counter := func(name, help string, c *Counter) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, c.Load())
	}
	counter("qt_handshakes_ok_total", "Noise handshakes completed.", &HandshakeOK)
	counter("qt_handshakes_failed_total", "Noise handshakes failed or rejected.", &HandshakeFailed)
	counter("qt_streams_opened_total", "Streams opened.", &StreamsOpened)
	counter("qt_streams_failed_total", "Streams whose OPEN was refused or timed out.", &StreamsFailed)
	counter("qt_streams_aborted_total", "Streams ended with RST.", &StreamsAborted)
	counter("qt_conns_reused_total", "Streams placed on a connection that carried a stream before.", &ConnsReused)
	counter("qt_conns_broken_total", "Work connections closed after a stream instead of reused.", &ConnsBroken)
	counter("qt_pool_waits_total", "Streams that waited for a work connection.", &PoolWaits)
	counter("qt_pool_timeouts_total", "User connections refused for lack of a work connection.", &PoolTimeouts)
	counter("qt_need_conns_sent_total", "NEED_CONNS requests sent to clients.", &NeedConnsSent)
	counter("qt_bytes_sent_total", "Stream bytes read from local sockets.", &BytesSent)
	counter("qt_bytes_received_total", "Stream bytes written to local sockets.", &BytesReceived)
	counter("qt_httpupgrade_rejects_total", "HTTP requests that did not match the upgrade.", &HTTPUpgradeRejects)

	h := OpenLatency
	fmt.Fprintf(w, "# HELP qt_open_latency_seconds Time from a user connection to its OPEN_ACK.\n# TYPE qt_open_latency_seconds histogram\n")
	for i, b := range h.bounds {
		fmt.Fprintf(w, "qt_open_latency_seconds_bucket{le=\"%g\"} %d\n", b, h.buckets[i].Load())
	}
	fmt.Fprintf(w, "qt_open_latency_seconds_bucket{le=\"+Inf\"} %d\n", h.count.Load())
	fmt.Fprintf(w, "qt_open_latency_seconds_sum %g\nqt_open_latency_seconds_count %d\n",
		time.Duration(h.sumNs.Load()).Seconds(), h.count.Load())

	gaugeMu.Lock()
	names := make([]string, 0, len(gauges))
	for n := range gauges {
		names = append(names, n)
	}
	sort.Strings(names)
	entries := make([]gaugeEntry, len(names))
	for i, n := range names {
		entries[i] = gauges[n]
	}
	gaugeMu.Unlock()
	for i, name := range names {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, entries[i].help, name)
		for _, s := range entries[i].fn() {
			fmt.Fprintf(w, "%s%s %g\n", name, formatLabels(s.Labels), s.Value)
		}
	}
}

func formatLabels(l map[string]string) string {
	if len(l) == 0 {
		return ""
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(l[k])
		parts[i] = k + `="` + v + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// Handler serves /metrics and, when withPprof, /debug/pprof/.
func Handler(withPprof bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		Write(w)
	})
	if withPprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	return mux
}
