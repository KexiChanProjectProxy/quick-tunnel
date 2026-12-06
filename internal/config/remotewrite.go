package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
)

// Defaults of a remote_write entry.
const (
	DefaultRemoteWriteInterval = 15 * time.Second
	DefaultRemoteWriteJob      = "quick-tunnel"
)

// RemoteWriteSpec is one Prometheus remote-write target the server pushes
// its metrics to.
type RemoteWriteSpec struct {
	// Name labels this target's own qt_remote_write_* series and its logs;
	// the default is the URL's host.
	Name     string        `yaml:"name"`
	URL      string        `yaml:"url"`
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
	// Labels are added to every series. job defaults to quick-tunnel and
	// instance to the host name; an empty value leaves the label out.
	Labels      map[string]string `yaml:"labels"`
	Headers     map[string]string `yaml:"headers"`
	BasicAuth   *BasicAuth        `yaml:"basic_auth"`
	BearerToken string            `yaml:"bearer_token"`
	// BearerTokenFile is read on every request, so the token can rotate.
	BearerTokenFile string          `yaml:"bearer_token_file"`
	TLS             *RemoteWriteTLS `yaml:"tls"`
}

// BasicAuth is HTTP basic authentication. PasswordFile is read on every
// request.
type BasicAuth struct {
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
}

// RemoteWriteTLS configures TLS to the remote-write endpoint.
type RemoteWriteTLS struct {
	CA         string `yaml:"ca"`
	Cert       string `yaml:"cert"` // client certificate
	Key        string `yaml:"key"`
	ServerName string `yaml:"server_name"`
	Insecure   bool   `yaml:"insecure"`
}

func (t *RemoteWriteTLS) build() (*tls.Config, error) {
	if t == nil {
		return nil, nil
	}
	cfg := &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: t.Insecure, MinVersion: tls.VersionTLS12}
	if t.CA != "" {
		pem, err := os.ReadFile(t.CA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", t.CA)
		}
		cfg.RootCAs = pool
	}
	if (t.Cert == "") != (t.Key == "") {
		return nil, fmt.Errorf("cert and key go together")
	}
	if t.Cert != "" {
		c, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return cfg, nil
}

// BuildRemoteWriters returns a writer of g for each remote_write entry.
// userAgent identifies this build in the requests.
func (c *Server) BuildRemoteWriters(log *slog.Logger, g prometheus.Gatherer, userAgent string) ([]*metrics.RemoteWriter, error) {
	host, _ := os.Hostname()
	seen := map[string]bool{}
	var out []*metrics.RemoteWriter
	for i, rw := range c.RemoteWrite {
		where := fmt.Sprintf("remote_write[%d]", i)
		u, err := url.Parse(rw.URL)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("%s: url %q: want an http:// or https:// URL", where, rw.URL)
		}
		name := rw.Name
		if name == "" {
			name = u.Host
		}
		if seen[name] {
			return nil, fmt.Errorf("%s: name %q used twice; give the entries distinct names", where, name)
		}
		seen[name] = true
		labels := map[string]string{"job": DefaultRemoteWriteJob, "instance": host}
		for k, v := range rw.Labels {
			labels[k] = v
		}
		tc, err := rw.TLS.build()
		if err != nil {
			return nil, fmt.Errorf("%s: tls: %w", where, err)
		}
		o := metrics.RemoteWriteOptions{
			Name: name, URL: rw.URL, Interval: rw.Interval, Timeout: rw.Timeout,
			Labels: labels, Headers: rw.Headers, TLS: tc, UserAgent: userAgent, Logger: log,
			BearerToken: rw.BearerToken, BearerTokenFile: rw.BearerTokenFile,
		}
		if o.Interval == 0 {
			o.Interval = DefaultRemoteWriteInterval
		}
		if ba := rw.BasicAuth; ba != nil {
			if ba.Username == "" {
				return nil, fmt.Errorf("%s: basic_auth: username is required", where)
			}
			o.Username, o.Password, o.PasswordFile = ba.Username, ba.Password, ba.PasswordFile
		}
		w, err := metrics.NewRemoteWriter(g, o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		out = append(out, w)
	}
	return out, nil
}

// RunRemoteWriters runs each writer until ctx ends and returns a function
// that waits until each has sent its final stale markers.
func RunRemoteWriters(ctx context.Context, writers []*metrics.RemoteWriter) (wait func()) {
	var wg sync.WaitGroup
	for _, w := range writers {
		wg.Go(func() { w.Run(ctx) })
	}
	return wg.Wait
}
