package metrics

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/encoding/protowire"
)

type gotSample struct {
	value float64
	ts    int64
}

type gotRequest struct {
	header http.Header
	series map[string]gotSample // name{k="v",...} with sorted labels, __name__ as the name
	meta   map[string]int       // family name -> type
	sorted bool                 // every series had its labels sorted
}

// receiver is a remote-write endpoint that records each decoded request
// and answers with the next status in statuses, then 204.
type receiver struct {
	t        *testing.T
	mu       sync.Mutex
	reqs     []gotRequest
	statuses []int
	srv      *httptest.Server
}

func newReceiver(t *testing.T, statuses ...int) *receiver {
	r := &receiver{t: t, statuses: statuses}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	pb, err := snappy.Decode(nil, body)
	if err != nil {
		r.t.Errorf("snappy: %v", err)
		http.Error(w, err.Error(), 400)
		return
	}
	got, err := decodeWriteRequest(pb)
	if err != nil {
		r.t.Errorf("decode: %v", err)
		http.Error(w, err.Error(), 400)
		return
	}
	got.header = req.Header.Clone()
	r.mu.Lock()
	r.reqs = append(r.reqs, got)
	status := http.StatusNoContent
	if len(r.statuses) > 0 {
		status, r.statuses = r.statuses[0], r.statuses[1:]
	}
	r.mu.Unlock()
	w.WriteHeader(status)
}

func (r *receiver) requests() []gotRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]gotRequest(nil), r.reqs...)
}

func decodeWriteRequest(b []byte) (gotRequest, error) {
	out := gotRequest{series: map[string]gotSample{}, meta: map[string]int{}, sorted: true}
	err := fields(b, func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error {
		switch num {
		case 1:
			var ls [][2]string
			var s gotSample
			err := fields(v, func(num protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
				switch num {
				case 1:
					var l [2]string
					err := fields(v, func(num protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
						l[num-1] = string(v)
						return nil
					})
					ls = append(ls, l)
					return err
				case 2:
					return fields(v, func(num protowire.Number, _ protowire.Type, _ []byte, n uint64) error {
						if num == 1 {
							s.value = math.Float64frombits(n)
						} else {
							s.ts = int64(n)
						}
						return nil
					})
				}
				return nil
			})
			if err != nil {
				return err
			}
			if !sort.SliceIsSorted(ls, func(i, j int) bool { return ls[i][0] < ls[j][0] }) {
				out.sorted = false
			}
			name := ""
			var parts []string
			for _, l := range ls {
				if l[0] == "__name__" {
					name = l[1]
				} else {
					parts = append(parts, l[0]+"=\""+l[1]+"\"")
				}
			}
			if len(parts) > 0 {
				name += "{" + strings.Join(parts, ",") + "}"
			}
			out.series[name] = s
		case 3:
			var name string
			var mt int
			err := fields(v, func(num protowire.Number, _ protowire.Type, v []byte, n uint64) error {
				switch num {
				case 1:
					mt = int(n)
				case 2:
					name = string(v)
				}
				return nil
			})
			out.meta[name] = mt
			return err
		}
		return nil
	})
	return out, err
}

// fields walks one protobuf message, passing bytes fields as v and
// varint and fixed64 fields as n.
func fields(b []byte, f func(protowire.Number, protowire.Type, []byte, uint64) error) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		var v []byte
		var x uint64
		switch typ {
		case protowire.BytesType:
			v, n = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			x, n = protowire.ConsumeVarint(b)
		case protowire.Fixed64Type:
			x, n = protowire.ConsumeFixed64(b)
		default:
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		if err := f(num, typ, v, x); err != nil {
			return err
		}
	}
	return nil
}

func newWriter(t *testing.T, g prometheus.Gatherer, url string, mod func(*RemoteWriteOptions)) *RemoteWriter {
	t.Helper()
	o := RemoteWriteOptions{Name: "test", URL: url, Interval: time.Second, Timeout: time.Second,
		Labels: map[string]string{"job": "qt", "instance": "box", "env": "", "region": "r1"}}
	if mod != nil {
		mod(&o)
	}
	w, err := NewRemoteWriter(g, o)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestRemoteWriteEncodes(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "t_events_total", Help: "h"}, []string{"kind", "region"})
	c.WithLabelValues("a", "own").Add(3)
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "t_level"})
	g.Set(-1.5)
	h := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "t_seconds", Buckets: []float64{0.5, 1}})
	h.Observe(0.2)
	h.Observe(0.7)
	h.Observe(3)
	s := prometheus.NewSummary(prometheus.SummaryOpts{Name: "t_sum", Objectives: map[float64]float64{0.5: 0.05}})
	s.Observe(2)
	reg.MustRegister(c, g, h, s)

	tok := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tok, []byte("sekret\n"), 0o600)
	rcv := newReceiver(t)
	w := newWriter(t, reg, rcv.srv.URL, func(o *RemoteWriteOptions) {
		o.BearerTokenFile = tok
		o.Headers = map[string]string{"X-Scope-OrgID": "tenant"}
		o.UserAgent = "quick-tunnel/test"
	})
	now := time.UnixMilli(1_700_000_000_123)
	if err := w.Push(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	reqs := rcv.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	for k, want := range map[string]string{
		"Content-Encoding":                  "snappy",
		"Content-Type":                      "application/x-protobuf",
		"X-Prometheus-Remote-Write-Version": "0.1.0",
		"Authorization":                     "Bearer sekret",
		"X-Scope-Orgid":                     "tenant",
		"User-Agent":                        "quick-tunnel/test",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if !r.sorted {
		t.Error("labels not sorted")
	}
	ext := `instance="box",job="qt"`
	want := map[string]float64{
		// The series' own region wins over the external one.
		`t_events_total{instance="box",job="qt",kind="a",region="own"}`: 3,
		`t_level{` + ext + `,region="r1"}`:                              -1.5,
		`t_seconds_bucket{` + ext + `,le="0.5",region="r1"}`:            1,
		`t_seconds_bucket{` + ext + `,le="1",region="r1"}`:              2,
		`t_seconds_bucket{` + ext + `,le="+Inf",region="r1"}`:           3,
		`t_seconds_sum{` + ext + `,region="r1"}`:                        3.9,
		`t_seconds_count{` + ext + `,region="r1"}`:                      3,
		`t_sum{` + ext + `,quantile="0.5",region="r1"}`:                 2,
		`t_sum_sum{` + ext + `,region="r1"}`:                            2,
		`t_sum_count{` + ext + `,region="r1"}`:                          1,
	}
	if len(r.series) != len(want) {
		t.Errorf("got %d series, want %d: %v", len(r.series), len(want), r.series)
	}
	for k, v := range want {
		got, ok := r.series[k]
		if !ok {
			t.Errorf("missing %s; have %v", k, r.series)
			continue
		}
		if math.Abs(got.value-v) > 1e-9 || got.ts != now.UnixMilli() {
			t.Errorf("%s = %v@%d, want %v@%d", k, got.value, got.ts, v, now.UnixMilli())
		}
	}
	if r.meta["t_events_total"] != 1 || r.meta["t_level"] != 2 || r.meta["t_seconds"] != 3 || r.meta["t_sum"] != 5 {
		t.Errorf("metadata %v", r.meta)
	}
}

func TestRemoteWriteStaleMarkers(t *testing.T) {
	reg := prometheus.NewRegistry()
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "t_g"}, []string{"client"})
	g.WithLabelValues("a").Set(1)
	g.WithLabelValues("b").Set(2)
	reg.MustRegister(g)
	rcv := newReceiver(t)
	w := newWriter(t, reg, rcv.srv.URL, func(o *RemoteWriteOptions) { o.Labels = nil })
	ctx := context.Background()
	t0 := time.UnixMilli(1000)
	if err := w.Push(ctx, t0); err != nil {
		t.Fatal(err)
	}
	g.DeleteLabelValues("b")
	if err := w.Push(ctx, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := w.Push(ctx, t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := w.Stop(ctx, t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	reqs := rcv.requests()
	if len(reqs) != 4 {
		t.Fatalf("%d requests", len(reqs))
	}
	isStale := func(s gotSample) bool { return math.Float64bits(s.value) == math.Float64bits(StaleNaN) }
	if s := reqs[1].series[`t_g{client="b"}`]; !isStale(s) || s.ts != 2000 {
		t.Errorf("second push: b = %v, want a stale marker", s)
	}
	if _, ok := reqs[2].series[`t_g{client="b"}`]; ok {
		t.Error("third push repeats b's stale marker")
	}
	if len(reqs[3].series) != 1 || !isStale(reqs[3].series[`t_g{client="a"}`]) {
		t.Errorf("stop: %v, want a stale marker for a only", reqs[3].series)
	}
}

func TestRemoteWriteRetries(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "t_g"}))
	ctx := context.Background()

	// 5xx and 429 are retried within the push.
	rcv := newReceiver(t, 503, 429)
	w := newWriter(t, reg, rcv.srv.URL, nil)
	if err := w.Push(ctx, time.Now()); err != nil {
		t.Fatalf("push after retries: %v", err)
	}
	if n := len(rcv.requests()); n != 3 {
		t.Fatalf("%d requests, want 3", n)
	}

	// Other 4xx are not.
	rcv = newReceiver(t, 400)
	w = newWriter(t, reg, rcv.srv.URL, nil)
	if err := w.Push(ctx, time.Now()); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("push: %v, want the 400", err)
	}
	if n := len(rcv.requests()); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
	if err := w.Push(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	m := gatherOne(t, RemoteWriteCollector(w))
	if m[`qt_remote_write_pushes_total{remote="test",result="ok"}`] != 1 ||
		m[`qt_remote_write_pushes_total{remote="test",result="failed"}`] != 1 ||
		m[`qt_remote_write_samples_total{remote="test"}`] != 1 ||
		m[`qt_remote_write_last_success_timestamp_seconds{remote="test"}`] == 0 {
		t.Errorf("own series: %v", m)
	}

	// A receiver that keeps failing ends the push when its context does.
	var hits atomic.Int64
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(502)
	}))
	defer down.Close()
	w = newWriter(t, reg, down.URL, nil)
	cctx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := w.Push(cctx, time.Now()); err == nil {
		t.Fatal("push to a failing receiver succeeded")
	}
	if d := time.Since(start); d > 2*time.Second || hits.Load() < 2 {
		t.Errorf("took %v over %d attempts", d, hits.Load())
	}
}

func TestRemoteWriteBatches(t *testing.T) {
	reg := prometheus.NewRegistry()
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "t_g"}, []string{"i"})
	n := MaxSeriesPerRequest*2 + 5
	for i := range n {
		g.WithLabelValues(string(rune('a'+i%26)) + time.Duration(i).String()).Set(float64(i))
	}
	reg.MustRegister(g)
	rcv := newReceiver(t)
	w := newWriter(t, reg, rcv.srv.URL, nil)
	if err := w.Push(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	reqs := rcv.requests()
	if len(reqs) != 3 {
		t.Fatalf("%d requests, want 3", len(reqs))
	}
	total := 0
	for i, r := range reqs {
		total += len(r.series)
		if (len(r.meta) > 0) != (i == 0) {
			t.Errorf("request %d has %d metadata", i, len(r.meta))
		}
	}
	if total != n {
		t.Errorf("%d series, want %d", total, n)
	}
}

func TestRemoteWriteRun(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "t_g"}))
	rcv := newReceiver(t)
	w := newWriter(t, reg, rcv.srv.URL, func(o *RemoteWriteOptions) { o.Interval = 50 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	time.Sleep(180 * time.Millisecond)
	cancel()
	<-done
	reqs := rcv.requests()
	if len(reqs) < 3 {
		t.Fatalf("%d requests", len(reqs))
	}
	last := reqs[len(reqs)-1]
	for k, s := range last.series {
		if math.Float64bits(s.value) != math.Float64bits(StaleNaN) {
			t.Errorf("final push: %s = %v, want a stale marker", k, s.value)
		}
	}
}

func TestRemoteWriteOptions(t *testing.T) {
	reg := prometheus.NewRegistry()
	for _, o := range []RemoteWriteOptions{
		{URL: "", Interval: time.Second},
		{URL: "ftp://x", Interval: time.Second},
		{URL: "http://x", Interval: 0},
		{URL: "http://x", Interval: time.Second, Username: "u", BearerToken: "t"},
		{URL: "http://x", Interval: time.Second, Password: "p", PasswordFile: "f"},
		{URL: "http://x", Interval: time.Second, Labels: map[string]string{"__x": "y"}},
		{URL: "http://x", Interval: time.Second, Labels: map[string]string{"a-b": "y"}},
	} {
		if _, err := NewRemoteWriter(reg, o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func gatherOne(t *testing.T, c prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			var parts []string
			for _, l := range m.GetLabel() {
				parts = append(parts, l.GetName()+"=\""+l.GetValue()+"\"")
			}
			v := m.GetCounter().GetValue() + m.GetGauge().GetValue()
			out[mf.GetName()+"{"+strings.Join(parts, ",")+"}"] = v
		}
	}
	return out
}
