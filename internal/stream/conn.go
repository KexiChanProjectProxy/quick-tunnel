// Package stream runs streams over work connections: one user connection at
// a time on each work connection, which returns to the idle pool after the
// stream ends.
//
// # Ending a stream
//
// Each side ends its sending direction with a terminal frame: EOF when its
// local socket reached a clean end, RST when it aborts. A side may send EOF
// and later RST (an abort after a clean half-close, when its local socket
// can no longer take the peer's data), but nothing after RST, and no DATA
// after either. A side is idle again once it has sent a terminal frame and
// received one. Frames on one connection are ordered, so a stream's frames
// cannot reach the next stream: the server only sends the next OPEN once it
// is idle, after the peer's terminal frame. The one frame that can arrive
// after a side went idle is a late RST for the stream that just ended; it
// carries that stream's serial and is ignored. Any other serial mismatch is
// a protocol error and closes the connection.
package stream

import (
	"encoding/binary"
	"sync/atomic"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
)

var epoch = time.Now()

// monoNow is monotonic nanoseconds since process start.
func monoNow() int64 { return int64(time.Since(epoch)) }

// Conn is a work connection: a secure connection with the bookkeeping both
// ends keep for it.
type Conn struct {
	*secure.Conn

	// Seq numbers the connections of one pool from 1; a higher one is newer.
	Seq       uint64
	Path      string
	CreatedAt time.Time

	lastRecv atomic.Int64 // monoNow of the last frame received
	srtt     atomic.Int64 // smoothed RTT in ns, 0 until measured
	retired  atomic.Bool  // the peer sent RETIRE
}

// NewConn wraps an established secure connection.
func NewConn(sc *secure.Conn, seq uint64, path string) *Conn {
	c := &Conn{Conn: sc, Seq: seq, Path: path, CreatedAt: time.Now()}
	c.lastRecv.Store(monoNow())
	return c
}

// ReadFrame reads the next frame and records when it arrived.
func (c *Conn) ReadFrame() (typ byte, serial uint32, body []byte, err error) {
	typ, serial, body, err = c.Conn.ReadFrame()
	if err == nil {
		c.lastRecv.Store(monoNow())
	}
	return
}

// SinceRecv is how long ago the last frame arrived.
func (c *Conn) SinceRecv() time.Duration {
	return time.Duration(monoNow() - c.lastRecv.Load())
}

// SRTT is the smoothed round-trip time, false until a PONG was received.
func (c *Conn) SRTT() (time.Duration, bool) {
	v := c.srtt.Load()
	return time.Duration(v), v > 0
}

// Retired reports whether the peer asked to retire this connection.
func (c *Conn) Retired() bool { return c.retired.Load() }

// Ping sends a PING unless a write is in progress. Only idle connections are
// pinged: a busy connection's writer may be blocked on a full send buffer.
func (c *Conn) Ping() error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(monoNow()))
	_, err := c.TryWriteFrame(proto.TypePing, 0, b[:])
	return err
}

// Retire tells the peer not to open new streams on this connection.
func (c *Conn) Retire() error {
	return c.WriteFrame(proto.TypeRetire, 0, nil)
}

// HandleConnFrame handles the frames valid in any state: PING, PONG and
// RETIRE. It reports whether typ was one of them. It never blocks on a write:
// a PONG is skipped when another write is in progress.
func (c *Conn) HandleConnFrame(typ byte, body []byte) bool {
	switch typ {
	case proto.TypePing:
		_, _ = c.TryWriteFrame(proto.TypePong, 0, body)
		return true
	case proto.TypePong:
		if len(body) == 8 {
			if rtt := monoNow() - int64(binary.BigEndian.Uint64(body)); rtt > 0 {
				c.recordRTT(rtt)
			}
		}
		return true
	case proto.TypeRetire:
		c.retired.Store(true)
		return true
	}
	return false
}

func (c *Conn) recordRTT(rtt int64) {
	for {
		old := c.srtt.Load()
		next := rtt
		if old > 0 {
			next = old + (rtt-old)/8
		}
		if c.srtt.CompareAndSwap(old, next) {
			return
		}
	}
}

// Preferred orders connections for the next stream: measured before
// unmeasured, then lower smoothed RTT, then newer.
func Preferred(a, b *Conn) bool {
	ar, aok := a.SRTT()
	br, bok := b.SRTT()
	switch {
	case aok != bok:
		return aok
	case aok && ar != br:
		return ar < br
	default:
		return a.Seq > b.Seq
	}
}
