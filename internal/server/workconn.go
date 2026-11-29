package server

import (
	"net"
	"sync"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/stream"
)

// maxDialFailures is how many OPENs in a row the client may refuse on one
// connection before it is closed; mirrors anytls's maxHandshakeFailures.
const maxDialFailures = 3

type workConn struct {
	*stream.Conn
	sess *session
	in   ingress

	mu      sync.Mutex
	dead    bool
	serial  uint32 // serial of the last OPEN sent
	pending *pendingOpen

	// Owned by the reading goroutine.
	ended    uint32 // serial of the last stream that ended
	uses     int
	failures int
}

type openOutcome int

const (
	openOK      openOutcome = iota // the stream runs on the connection
	openRefused                    // the client could not reach the target
	openRetry                      // the connection failed; try another
)

type pendingOpen struct {
	serial uint32
	user   net.Conn
	proxy  *proxy
	start  time.Time
	result chan openOutcome
}

// open sends OPEN for user on wc, which the caller claimed, and waits for
// the client's answer. On openOK the reading goroutine owns user from then
// on.
func (wc *workConn) open(user net.Conn, p *proxy, start time.Time) openOutcome {
	po := &pendingOpen{user: user, proxy: p, start: start, result: make(chan openOutcome, 1)}
	wc.mu.Lock()
	if wc.dead {
		wc.mu.Unlock()
		return openRetry
	}
	wc.serial++
	po.serial = wc.serial
	wc.pending = po
	wc.mu.Unlock()

	body := proto.OpenBody{Proxy: p.spec.Name, UserAddr: user.RemoteAddr().String()}.Marshal(nil)
	if err := wc.WriteFrame(proto.TypeOpen, po.serial, body); err != nil {
		if wc.abandon(po) {
			_ = wc.Close()
			return openRetry
		}
		return <-po.result
	}
	timer := time.NewTimer(wc.sess.srv.cfg.OpenAckTimeout)
	defer timer.Stop()
	select {
	case out := <-po.result:
		return out
	case <-timer.C:
	}
	if wc.abandon(po) {
		wc.sess.log.Warn("no OPEN_ACK in time, closing the connection", "seq", wc.Seq, "timeout", wc.sess.srv.cfg.OpenAckTimeout)
		_ = wc.Close()
		return openRetry
	}
	// The answer arrived as the timer fired.
	return <-po.result
}

// abandon withdraws po if the reader has not taken it yet.
func (wc *workConn) abandon(po *pendingOpen) bool {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if wc.pending == po {
		wc.pending = nil
		return true
	}
	return false
}

func (wc *workConn) take(serial uint32) *pendingOpen {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	po := wc.pending
	if po == nil || po.serial != serial {
		return nil
	}
	wc.pending = nil
	return po
}

// run reads wc until it fails, running each stream on this goroutine.
func (wc *workConn) run() {
	log := wc.sess.log.With("seq", wc.Seq, "path", wc.Path)
	defer func() {
		wc.mu.Lock()
		wc.dead = true
		po := wc.pending
		wc.pending = nil
		wc.mu.Unlock()
		if po != nil {
			po.result <- openRetry
		}
		_ = wc.Close()
		wc.Release()
		wc.sess.remove(wc)
	}()
	opts := wc.sess.srv.cfg.Stream
	for {
		typ, serial, body, err := wc.ReadFrame()
		if err != nil {
			return
		}
		if wc.HandleConnFrame(typ, body) {
			if typ == proto.TypeRetire && wc.sess.takeIdle(wc) {
				return
			}
			continue
		}
		switch typ {
		case proto.TypeOpenAck:
			po := wc.take(serial)
			if po == nil {
				log.Warn("OPEN_ACK for no pending OPEN", "serial", serial)
				return
			}
			status := proto.AckDialFailed
			if len(body) > 0 {
				status = body[0]
			}
			wc.ended = serial
			if status != proto.AckOK {
				metrics.StreamsFailed.Inc()
				po.result <- openRefused
				// The refusal ends the client's direction; end ours.
				if err := wc.WriteFrame(proto.TypeRST, serial, nil); err != nil {
					return
				}
				wc.failures++
				if wc.failures >= maxDialFailures {
					log.Debug("closing connection after refused streams", "refused", wc.failures)
					return
				}
				wc.sess.release(wc)
				continue
			}
			wc.failures = 0
			metrics.StreamsOpened.Inc()
			metrics.OpenLatency.Observe(time.Since(po.start))
			if wc.uses > 0 {
				metrics.ConnsReused.Inc()
			}
			wc.uses++
			po.result <- openOK

			o := opts
			o.Zstd, o.Level = po.proxy.spec.Zstd, po.proxy.level
			ps := po.proxy.stats
			if ps != nil {
				ps.Opened.Add(1)
				o.Stats = &ps.Stream
			}
			res := stream.Relay(wc.Conn, serial, po.user, o)
			ps.userEnd()
			metrics.BytesSent.Add(res.Sent)
			metrics.BytesReceived.Add(res.Received)
			if res.Aborted {
				metrics.StreamsAborted.Inc()
			}
			if !res.Reusable {
				metrics.ConnsBroken.Inc()
				log.Debug("connection not reusable after stream", "err", res.Err)
				return
			}
			wc.sess.release(wc)
		case proto.TypeRST:
			if serial == wc.ended {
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
