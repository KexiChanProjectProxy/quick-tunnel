package client

import (
	"encoding/json"
	"sort"
	"sync/atomic"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/procstat"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// proxyCounters is what the client spent on one proxy, across sessions.
type proxyCounters struct {
	stream     stream.Stats
	localFails atomic.Int64
}

// StatsReport builds the STATS body the client sends to the server.
func (c *Client) StatsReport() proto.ClientStats {
	r := proto.ClientStats{
		Time:      time.Now().UnixMilli(),
		StartTime: procstat.StartTime.Unix(),
		Version:   c.cfg.Version,
		Process:   procstat.Read(),
	}
	z := compress.ReadStats()
	for _, e := range z.Encoders {
		r.Zstd.EncodersActive += e.Active
		r.Zstd.EncodersIdle += e.Idle
		r.Zstd.EncodersCreated += e.Created
	}
	r.Zstd.DecodersActive, r.Zstd.DecodersIdle, r.Zstd.DecodersCreated = z.DecActive, z.DecIdle, z.DecCreated

	pools := map[string]PathStat{}
	if ss := c.current.Load(); ss != nil {
		for _, p := range ss.pools {
			pools[p.path.Name] = p.stat()
		}
	}
	for name, fails := range c.dialFails {
		st := pools[name]
		r.Paths = append(r.Paths, proto.PathStats{
			Name: name, Total: st.Total, Idle: st.Idle, Dialing: st.Dialing, DialFailures: fails.Load(),
		})
	}
	sort.Slice(r.Paths, func(i, j int) bool { return r.Paths[i].Name < r.Paths[j].Name })
	for name, pc := range c.proxyStats {
		r.Proxies = append(r.Proxies, proto.ProxyStats{
			Name:              name,
			EncodeSeconds:     time.Duration(pc.stream.EncodeNanos.Load()).Seconds(),
			DecodeSeconds:     time.Duration(pc.stream.DecodeNanos.Load()).Seconds(),
			LocalDialFailures: pc.localFails.Load(),
		})
	}
	sort.Slice(r.Proxies, func(i, j int) bool { return r.Proxies[i].Name < r.Proxies[j].Name })
	return r
}

func (ss *session) sendStats() error {
	body, err := json.Marshal(ss.c.StatsReport())
	if err != nil {
		return nil
	}
	if len(body) > proto.MaxBody {
		ss.c.log.Warn("STATS report too large, not sent", "bytes", len(body))
		return nil
	}
	return ss.ctrl.WriteFrame(proto.TypeStats, 0, body)
}
