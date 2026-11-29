package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/transport"
)

// scrape gathers reg and indexes every sample by its name and labels,
// written as name{k="v",...} with the labels sorted.
func scrape(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			var parts []string
			for _, l := range m.GetLabel() {
				parts = append(parts, fmt.Sprintf("%s=%q", l.GetName(), l.GetValue()))
			}
			key := mf.GetName()
			if len(parts) > 0 {
				key += "{" + strings.Join(parts, ",") + "}"
			}
			out[key] = value(mf.GetType(), m)
		}
	}
	return out
}

func value(t dto.MetricType, m *dto.Metric) float64 {
	switch t {
	case dto.MetricType_COUNTER:
		return m.GetCounter().GetValue()
	case dto.MetricType_GAUGE:
		return m.GetGauge().GetValue()
	case dto.MetricType_UNTYPED:
		return m.GetUntyped().GetValue()
	case dto.MetricType_HISTOGRAM:
		return float64(m.GetHistogram().GetSampleCount())
	}
	return 0
}

func TestMetrics(t *testing.T) {
	tn := newTunnel(t, setup{
		transport: transport.HTTPUpgrade,
		proxies: []client.Proxy{
			{Name: "plain", Local: echoServer(t)},
			{Name: "zecho", Local: echoServer(t), Zstd: true, ZstdLevel: compress.LevelFastest},
		},
	})
	reg := metrics.NewRegistry(tn.srv.Collector())

	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 24<<10)
	if err := echoOnce(tn.addr("zecho"), text); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(tn.addr("plain"), randBytes(100<<10)); err != nil {
		t.Fatal(err)
	}

	var m map[string]float64
	deadline := time.Now().Add(10 * time.Second)
	for {
		m = scrape(t, reg)
		// The echo has ended once the user connection is gone; the
		// client's report follows within a ping interval.
		_, reported := m[`qt_client_go_goroutines{client="office"}`]
		active := m[`qt_server_user_conns{client="office",port="`+fmt.Sprint(tn.ports["zecho"])+`",proxy="zecho"}`]
		decoded := m[`qt_client_zstd_codec_seconds_total{client="office",op="decode",proxy="zecho"}`]
		if reported && active == 0 && decoded > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics never settled: reported=%v active=%v decoded=%v", reported, active, decoded)
		}
		time.Sleep(100 * time.Millisecond)
	}

	want := func(key string, ok func(float64) bool, what string) {
		t.Helper()
		v, found := m[key]
		if !found {
			var near []string
			name, _, _ := strings.Cut(key, "{")
			for k := range m {
				if strings.HasPrefix(k, name) {
					near = append(near, k)
				}
			}
			t.Errorf("%s missing; have %v", key, near)
			return
		}
		if !ok(v) {
			t.Errorf("%s = %v, want %s", key, v, what)
		}
	}
	pos := func(v float64) bool { return v > 0 }
	eq := func(x float64) func(float64) bool { return func(v float64) bool { return v == x } }
	n := float64(len(text))
	zport := fmt.Sprint(tn.ports["zecho"])

	want(`qt_server_client_connected{client="office"}`, eq(1), "1")
	ingress := "ingress=" + fmt.Sprintf("%q", transport.HTTPUpgrade+"/"+tn.listenAddr)
	want(`qt_server_work_conns{client="office",host="localhost",`+ingress+`,path="main",state="idle"}`, pos, "> 0")
	want(`qt_server_work_conns_accepted_total{client="office",host="localhost",`+ingress+`,path="main"}`, pos, "> 0")
	want(`qt_server_user_conns_total{client="office",port="`+zport+`",proxy="zecho",result="opened"}`, eq(1), "1")
	want(`qt_server_proxy_bytes_total{client="office",dir="to_client",port="`+zport+`",proxy="zecho"}`, eq(n), "the payload")
	want(`qt_server_proxy_bytes_total{client="office",dir="from_client",port="`+zport+`",proxy="zecho"}`, eq(n), "the payload")
	want(`qt_zstd_raw_bytes_total{client="office",dir="to_client",level="fastest",proxy="zecho"}`, eq(n), "the payload")
	for _, dir := range []string{"to_client", "from_client"} {
		want(`qt_zstd_wire_bytes_total{client="office",dir="`+dir+`",level="fastest",proxy="zecho"}`,
			func(v float64) bool { return v > 0 && v < n/20 }, "well under the payload")
	}
	want(`qt_zstd_codec_seconds_total{client="office",level="fastest",op="encode",proxy="zecho"}`, pos, "> 0")
	want(`qt_zstd_codec_seconds_total{client="office",level="fastest",op="decode",proxy="zecho"}`, pos, "> 0")
	want(`qt_client_zstd_codec_seconds_total{client="office",op="encode",proxy="zecho"}`, pos, "> 0")
	want(`qt_client_zstd_codec_seconds_total{client="office",op="encode",proxy="plain"}`, eq(0), "0")
	want(`qt_client_info{client="office",version="test"}`, eq(1), "1")
	want(`qt_client_process_cpu_seconds_total{client="office"}`, pos, "> 0")
	want(`qt_client_go_alloc_bytes_total{client="office"}`, pos, "> 0")
	want(`qt_client_go_memory_total_bytes{client="office"}`, pos, "> 0")
	want(`qt_client_work_conns{client="office",path="main",state="idle"}`, pos, "> 0")
	want(`qt_client_dial_failures_total{client="office",path="main"}`, eq(0), "0")
	want(`qt_client_stats_age_seconds{client="office"}`, func(v float64) bool { return v < 5 }, "< 5s")
	want(`qt_zstd_encoders_created_total{level="fastest"}`, pos, "> 0")
	want(`go_goroutines`, pos, "> 0")
	want(`process_cpu_seconds_total`, pos, "> 0")
	want(`qt_streams_opened_total`, pos, "> 0")

	// The HTTP handler serves the same registry, with pprof next to it.
	h := httptest.NewServer(metrics.Handler(reg, true))
	defer h.Close()
	for _, path := range []string{"/metrics", "/debug/pprof/heap", "/debug/pprof/goroutine?debug=1"} {
		resp, err := http.Get(h.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || len(body) == 0 {
			t.Fatalf("%s: %s", path, resp.Status)
		}
		if path == "/metrics" && !bytes.Contains(body, []byte(`qt_client_go_goroutines{client="office"}`)) {
			t.Fatalf("/metrics lacks the client's series:\n%.2000s", body)
		}
	}

	// The client's series go away with its session.
	tn.cliCancel()
	<-tn.cliDone
	deadline = time.Now().Add(10 * time.Second)
	for {
		m = scrape(t, reg)
		_, still := m[`qt_client_go_goroutines{client="office"}`]
		if !still && m[`qt_server_client_connected{client="office"}`] == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client series outlived the session")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Counters survive it.
	want(`qt_server_user_conns_total{client="office",port="`+zport+`",proxy="zecho",result="opened"}`, eq(1), "1")
}
