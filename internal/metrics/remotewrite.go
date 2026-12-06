package metrics

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/snappy"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/encoding/protowire"
)

// StaleNaN is the value Prometheus reads as "this series ended".
var StaleNaN = math.Float64frombits(0x7ff0000000000002)

// MaxSeriesPerRequest bounds one remote-write request; a larger gather is
// split over several requests.
const MaxSeriesPerRequest = 2000

// RemoteWriteOptions configure one remote-write target.
type RemoteWriteOptions struct {
	// Name is the remote label of this target's own series and its name in
	// logs.
	Name string
	URL  string
	// Interval is the time between pushes, and also bounds the retries of
	// one push.
	Interval time.Duration
	// Timeout bounds one HTTP request.
	Timeout time.Duration
	// Labels are added to every series that does not have the label
	// already, as Prometheus does with external labels.
	Labels map[string]string
	// Headers are set on every request.
	Headers map[string]string
	// Username and Password, or Password read from PasswordFile on each
	// request, give basic authentication.
	Username, Password, PasswordFile string
	// BearerToken, or a token read from BearerTokenFile on each request.
	BearerToken, BearerTokenFile string
	TLS                          *tls.Config
	UserAgent                    string
	Logger                       *slog.Logger
}

// RemoteWriter pushes a gatherer's series to a Prometheus remote-write
// endpoint (protocol 1.0) every interval. Values are pushed as they are
// at the time of the push, so a failed push loses one point and nothing
// is buffered. A series that disappears gets a stale marker, as a scrape
// would give it, and so does every series when Run stops.
//
// RemoteWriteCollector reports its pushes.
type RemoteWriter struct {
	g      prometheus.Gatherer
	o      RemoteWriteOptions
	hc     *http.Client
	labels []label // sorted

	last map[string][]label // series sent or attempted, by key

	pushesOK, pushesFailed atomic.Int64
	samples                atomic.Int64
	lastOK                 atomic.Int64 // unix nanos
}

// NewRemoteWriter checks o and returns a writer of g.
func NewRemoteWriter(g prometheus.Gatherer, o RemoteWriteOptions) (*RemoteWriter, error) {
	if o.URL == "" {
		return nil, errors.New("url is required")
	}
	if !strings.HasPrefix(o.URL, "http://") && !strings.HasPrefix(o.URL, "https://") {
		return nil, fmt.Errorf("url %q: want http:// or https://", o.URL)
	}
	if o.Interval <= 0 {
		return nil, errors.New("interval must be positive")
	}
	if o.Timeout <= 0 {
		o.Timeout = min(10*time.Second, o.Interval)
	}
	if (o.Username != "" || o.Password != "" || o.PasswordFile != "") &&
		(o.BearerToken != "" || o.BearerTokenFile != "") {
		return nil, errors.New("basic auth and bearer token are exclusive")
	}
	if o.Password != "" && o.PasswordFile != "" {
		return nil, errors.New("password and password_file are exclusive")
	}
	if o.BearerToken != "" && o.BearerTokenFile != "" {
		return nil, errors.New("bearer_token and bearer_token_file are exclusive")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.UserAgent == "" {
		o.UserAgent = "quick-tunnel"
	}
	w := &RemoteWriter{g: g, o: o, last: map[string][]label{}}
	for k, v := range o.Labels {
		if !validLabelName(k) {
			return nil, fmt.Errorf("label %q: invalid name", k)
		}
		if v != "" {
			w.labels = append(w.labels, label{k, v})
		}
	}
	sortLabels(w.labels)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = o.TLS
	w.hc = &http.Client{Transport: tr, Timeout: o.Timeout}
	return w, nil
}

func validLabelName(s string) bool {
	if s == "" || strings.HasPrefix(s, "__") {
		return false
	}
	for i, r := range s {
		ok := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9'
		if !ok {
			return false
		}
	}
	return true
}

// Run pushes every interval until ctx ends, then pushes stale markers for
// every series it sent, within one timeout.
func (w *RemoteWriter) Run(ctx context.Context) {
	w.o.Logger.Info("remote write started", "remote", w.o.Name, "interval", w.o.Interval)
	t := time.NewTicker(w.o.Interval)
	defer t.Stop()
	failing := 0
	for {
		pctx, cancel := context.WithTimeout(ctx, w.o.Interval)
		err := w.Push(pctx, time.Now())
		cancel()
		switch {
		case err != nil && ctx.Err() == nil:
			if failing == 0 {
				w.o.Logger.Warn("remote write failed", "remote", w.o.Name, "err", err)
			} else {
				w.o.Logger.Debug("remote write failed", "remote", w.o.Name, "err", err)
			}
			failing++
		case err == nil && failing > 0:
			w.o.Logger.Info("remote write recovered", "remote", w.o.Name, "failed_pushes", failing)
			failing = 0
		}
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), w.o.Timeout)
			if err := w.Stop(fctx, time.Now()); err != nil {
				w.o.Logger.Warn("remote write: final stale markers not sent", "remote", w.o.Name, "err", err)
			}
			cancel()
			return
		case <-t.C:
		}
	}
}

// Push gathers once and sends the result, stamped now, with stale markers
// for the series sent before that are gone.
func (w *RemoteWriter) Push(ctx context.Context, now time.Time) error {
	mfs, gerr := w.g.Gather()
	if gerr != nil && len(mfs) == 0 {
		w.pushesFailed.Add(1)
		return fmt.Errorf("gather: %w", gerr)
	}
	ts := now.UnixMilli()
	series, meta := w.convert(mfs, ts)
	cur := make(map[string][]label, len(series))
	for _, s := range series {
		cur[seriesKey(s.labels)] = s.labels
	}
	for k, ls := range w.last {
		if _, ok := cur[k]; !ok {
			series = append(series, timeSeries{labels: ls, value: StaleNaN, ts: ts})
		}
	}
	err := w.send(ctx, series, meta)
	if err != nil {
		// Keep what may not have arrived, so a series that is gone now
		// still gets its stale marker later.
		for k, ls := range w.last {
			if _, ok := cur[k]; !ok {
				cur[k] = ls
			}
		}
	}
	w.last = cur
	if err == nil && gerr != nil {
		err = fmt.Errorf("gather (partial, sent): %w", gerr)
	}
	return err
}

// Stop sends a stale marker for every series sent so far.
func (w *RemoteWriter) Stop(ctx context.Context, now time.Time) error {
	if len(w.last) == 0 {
		return nil
	}
	ts := now.UnixMilli()
	series := make([]timeSeries, 0, len(w.last))
	for _, ls := range w.last {
		series = append(series, timeSeries{labels: ls, value: StaleNaN, ts: ts})
	}
	err := w.send(ctx, series, nil)
	if err == nil {
		clear(w.last)
	}
	return err
}

func (w *RemoteWriter) send(ctx context.Context, series []timeSeries, meta []metadata) error {
	var errs []error
	for i := 0; i < len(series) || i == 0; i += MaxSeriesPerRequest {
		batch := series[i:min(i+MaxSeriesPerRequest, len(series))]
		var m []metadata
		if i == 0 {
			m = meta
		}
		if len(batch) == 0 && len(m) == 0 {
			break
		}
		if err := w.post(ctx, encodeWriteRequest(batch, m)); err != nil {
			errs = append(errs, err)
			continue
		}
		w.samples.Add(int64(len(batch)))
	}
	if len(errs) > 0 {
		w.pushesFailed.Add(1)
		return errors.Join(errs...)
	}
	w.pushesOK.Add(1)
	w.lastOK.Store(time.Now().UnixNano())
	return nil
}

// errPermanent marks a response that a retry would not change.
type errPermanent struct{ error }

func (w *RemoteWriter) post(ctx context.Context, pb []byte) error {
	body := snappy.Encode(nil, pb)
	backoff := 250 * time.Millisecond
	for {
		err := w.postOnce(ctx, body)
		var perm errPermanent
		if err == nil || errors.As(err, &perm) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func (w *RemoteWriter) postOnce(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.o.URL, bytes.NewReader(body))
	if err != nil {
		return errPermanent{err}
	}
	for k, v := range w.o.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	req.Header.Set("User-Agent", w.o.UserAgent)
	switch {
	case w.o.Username != "" || w.o.Password != "" || w.o.PasswordFile != "":
		pw := w.o.Password
		if w.o.PasswordFile != "" {
			if pw, err = readSecret(w.o.PasswordFile); err != nil {
				return err
			}
		}
		req.SetBasicAuth(w.o.Username, pw)
	case w.o.BearerToken != "" || w.o.BearerTokenFile != "":
		tok := w.o.BearerToken
		if w.o.BearerTokenFile != "" {
			if tok, err = readSecret(w.o.BearerTokenFile); err != nil {
				return err
			}
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := w.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	err = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	if resp.StatusCode/100 == 5 || resp.StatusCode == http.StatusTooManyRequests {
		return err
	}
	return errPermanent{err}
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// ---- conversion ----

type label struct{ name, value string }

type timeSeries struct {
	labels []label // sorted, __name__ included
	value  float64
	ts     int64
}

type metadata struct {
	typ        int // prompb.MetricMetadata_MetricType
	name, help string
}

func sortLabels(ls []label) {
	slices.SortFunc(ls, func(a, b label) int { return strings.Compare(a.name, b.name) })
}

func seriesKey(ls []label) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.name)
		b.WriteByte(0xfe)
		b.WriteString(l.value)
		b.WriteByte(0xff)
	}
	return b.String()
}

func formatFloat(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func (w *RemoteWriter) convert(mfs []*dto.MetricFamily, now int64) ([]timeSeries, []metadata) {
	var out []timeSeries
	meta := make([]metadata, 0, len(mfs))
	for _, mf := range mfs {
		name := mf.GetName()
		typ := 0
		switch mf.GetType() {
		case dto.MetricType_COUNTER:
			typ = 1
		case dto.MetricType_GAUGE:
			typ = 2
		case dto.MetricType_HISTOGRAM:
			typ = 3
		case dto.MetricType_GAUGE_HISTOGRAM:
			typ = 4
		case dto.MetricType_SUMMARY:
			typ = 5
		}
		meta = append(meta, metadata{typ: typ, name: name, help: mf.GetHelp()})
		for _, m := range mf.GetMetric() {
			ts := now
			if m.TimestampMs != nil {
				ts = m.GetTimestampMs()
			}
			add := func(suffix string, v float64, extra ...label) {
				ls := make([]label, 0, len(m.GetLabel())+len(extra)+len(w.labels)+1)
				ls = append(ls, label{"__name__", name + suffix})
				for _, l := range m.GetLabel() {
					ls = append(ls, label{l.GetName(), l.GetValue()})
				}
				ls = append(ls, extra...)
				for _, el := range w.labels {
					if !slices.ContainsFunc(ls, func(l label) bool { return l.name == el.name }) {
						ls = append(ls, el)
					}
				}
				sortLabels(ls)
				out = append(out, timeSeries{labels: ls, value: v, ts: ts})
			}
			switch mf.GetType() {
			case dto.MetricType_COUNTER:
				add("", m.GetCounter().GetValue())
			case dto.MetricType_GAUGE:
				add("", m.GetGauge().GetValue())
			case dto.MetricType_UNTYPED:
				add("", m.GetUntyped().GetValue())
			case dto.MetricType_SUMMARY:
				s := m.GetSummary()
				for _, q := range s.GetQuantile() {
					add("", q.GetValue(), label{"quantile", formatFloat(q.GetQuantile())})
				}
				add("_sum", s.GetSampleSum())
				add("_count", float64(s.GetSampleCount()))
			case dto.MetricType_HISTOGRAM, dto.MetricType_GAUGE_HISTOGRAM:
				h := m.GetHistogram()
				inf := false
				for _, b := range h.GetBucket() {
					if math.IsInf(b.GetUpperBound(), 1) {
						inf = true
					}
					add("_bucket", float64(b.GetCumulativeCount()), label{"le", formatFloat(b.GetUpperBound())})
				}
				// Classic buckets end with +Inf; a native-only histogram
				// has none and is sent as its sum and count.
				if !inf && len(h.GetBucket()) > 0 {
					add("_bucket", float64(h.GetSampleCount()), label{"le", "+Inf"})
				}
				add("_sum", h.GetSampleSum())
				add("_count", float64(h.GetSampleCount()))
			}
		}
	}
	return out, meta
}

// encodeWriteRequest encodes a prometheus.WriteRequest (remote write 1.0):
//
//	WriteRequest   { repeated TimeSeries timeseries = 1; repeated MetricMetadata metadata = 3; }
//	TimeSeries     { repeated Label labels = 1; repeated Sample samples = 2; }
//	Label          { string name = 1; string value = 2; }
//	Sample         { double value = 1; int64 timestamp = 2; }
//	MetricMetadata { MetricType type = 1; string metric_family_name = 2; string help = 4; }
func encodeWriteRequest(series []timeSeries, meta []metadata) []byte {
	var b, ts, sub []byte
	for _, s := range series {
		ts = ts[:0]
		for _, l := range s.labels {
			sub = sub[:0]
			sub = protowire.AppendTag(sub, 1, protowire.BytesType)
			sub = protowire.AppendString(sub, l.name)
			sub = protowire.AppendTag(sub, 2, protowire.BytesType)
			sub = protowire.AppendString(sub, l.value)
			ts = protowire.AppendTag(ts, 1, protowire.BytesType)
			ts = protowire.AppendBytes(ts, sub)
		}
		sub = sub[:0]
		sub = protowire.AppendTag(sub, 1, protowire.Fixed64Type)
		sub = protowire.AppendFixed64(sub, math.Float64bits(s.value))
		sub = protowire.AppendTag(sub, 2, protowire.VarintType)
		sub = protowire.AppendVarint(sub, uint64(s.ts))
		ts = protowire.AppendTag(ts, 2, protowire.BytesType)
		ts = protowire.AppendBytes(ts, sub)
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendBytes(b, ts)
	}
	for _, m := range meta {
		sub = sub[:0]
		if m.typ != 0 {
			sub = protowire.AppendTag(sub, 1, protowire.VarintType)
			sub = protowire.AppendVarint(sub, uint64(m.typ))
		}
		sub = protowire.AppendTag(sub, 2, protowire.BytesType)
		sub = protowire.AppendString(sub, m.name)
		if m.help != "" {
			sub = protowire.AppendTag(sub, 4, protowire.BytesType)
			sub = protowire.AppendString(sub, m.help)
		}
		b = protowire.AppendTag(b, 3, protowire.BytesType)
		b = protowire.AppendBytes(b, sub)
	}
	return b
}

// ---- own series ----

var (
	rwPushesDesc = prometheus.NewDesc("qt_remote_write_pushes_total",
		"Remote-write pushes by result; a push is one gather, sent in one or more requests.",
		[]string{"remote", "result"}, nil)
	rwSamplesDesc = prometheus.NewDesc("qt_remote_write_samples_total",
		"Samples a remote-write target accepted, stale markers included.", []string{"remote"}, nil)
	rwLastOKDesc = prometheus.NewDesc("qt_remote_write_last_success_timestamp_seconds",
		"When a push last succeeded, Unix time; 0 before the first.", []string{"remote"}, nil)
)

// RemoteWriteCollector collects the qt_remote_write_* series of writers.
func RemoteWriteCollector(writers ...*RemoteWriter) prometheus.Collector {
	return rwCollector(writers)
}

type rwCollector []*RemoteWriter

func (rwCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- rwPushesDesc
	ch <- rwSamplesDesc
	ch <- rwLastOKDesc
}

func (c rwCollector) Collect(ch chan<- prometheus.Metric) {
	for _, w := range c {
		n := w.o.Name
		ch <- prometheus.MustNewConstMetric(rwPushesDesc, prometheus.CounterValue, float64(w.pushesOK.Load()), n, "ok")
		ch <- prometheus.MustNewConstMetric(rwPushesDesc, prometheus.CounterValue, float64(w.pushesFailed.Load()), n, "failed")
		ch <- prometheus.MustNewConstMetric(rwSamplesDesc, prometheus.CounterValue, float64(w.samples.Load()), n)
		var last float64
		if ns := w.lastOK.Load(); ns > 0 {
			last = float64(ns) / 1e9
		}
		ch <- prometheus.MustNewConstMetric(rwLastOKDesc, prometheus.GaugeValue, last, n)
	}
}
