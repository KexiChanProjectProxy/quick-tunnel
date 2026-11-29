package stream

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/compress"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
)

// Options configure one stream.
type Options struct {
	Zstd  bool
	Level compress.Level
	// DrainTimeout and DrainBytes bound how long and how much a side that
	// aborted discards while it waits for the peer's terminal frame. Past
	// either, the connection is closed instead of reused.
	DrainTimeout time.Duration
	DrainBytes   int64
	// Stats, when not nil, receives the stream's counts as it runs, so
	// long streams show up in metrics before they end. Several streams
	// may share one.
	Stats *Stats
}

// Stats counts the bytes and the zstd work of streams. Raw bytes are those
// read from and written to the local socket; wire bytes are the DATA bodies
// of streams with zstd on. Sent is the local → peer direction.
type Stats struct {
	RawSent, RawReceived   atomic.Int64
	WireSent, WireReceived atomic.Int64
	// EncodeNanos and DecodeNanos are the time spent in the zstd encoder
	// and decoder, not counting the tunnel's reads and writes.
	EncodeNanos, DecodeNanos atomic.Int64
}

const (
	DefaultDrainTimeout       = 2 * time.Second
	DefaultDrainBytes   int64 = 8 << 20
	// lateRSTTimeout bounds the write of a late RST from the reading
	// goroutine.
	lateRSTTimeout = 2 * time.Second
	// zstdReadLen keeps one local read, compressed and flushed, inside one
	// DATA frame even when the data is incompressible.
	zstdReadLen = proto.MaxBody - 64
	copyBufLen  = 64 << 10
)

// Result is the outcome of a stream.
type Result struct {
	// Reusable is true when both terminal frames were exchanged and the
	// connection may carry the next stream.
	Reusable bool
	// Err is why the connection is not reusable, nil when it is.
	Err error
	// Sent and Received count the stream's bytes as read from and written
	// to the local socket, before compression.
	Sent, Received int64
	// Aborted is true when either side ended its direction with RST.
	Aborted bool
}

// ErrProtocol wraps protocol violations by the peer.
var ErrProtocol = errors.New("protocol error")

func protocolErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// Relay runs the stream with the given serial between local and the peer.
// It must be called on the goroutine that reads c, and returns when the
// stream has ended on both directions. It closes local before returning.
func Relay(c *Conn, serial uint32, local net.Conn, opt Options) Result {
	if opt.DrainTimeout <= 0 {
		opt.DrainTimeout = DefaultDrainTimeout
	}
	if opt.DrainBytes <= 0 {
		opt.DrainBytes = DefaultDrainBytes
	}
	if opt.Stats == nil {
		opt.Stats = new(Stats)
	}
	r := &relay{c: c, serial: serial, local: local, opt: opt, st: opt.Stats, upDone: make(chan struct{})}
	go r.uplink()
	r.downlink()
	<-r.upDone
	_ = c.SetReadDeadline(time.Time{})
	_ = local.Close()

	res := Result{Sent: r.sent, Received: r.received, Aborted: r.sentRST || r.peerRST}
	if r.broken != nil {
		res.Err = r.broken
		_ = c.Close()
	} else {
		res.Reusable = true
	}
	return res
}

type relay struct {
	c      *Conn
	serial uint32
	local  net.Conn
	opt    Options
	st     *Stats

	upDone chan struct{}
	sent   int64 // written by uplink before upDone closes

	received int64 // downlink only

	// mu guards the state both goroutines look at, and every change of the
	// read deadline, so that a wake-up set by the uplink cannot be lost.
	mu         sync.Mutex
	upFinished bool
	sentEOF    bool
	sentRST    bool
	peerTerm   byte // 0 until the peer's first terminal frame
	peerRST    bool
	localDead  bool      // local was closed to abort the stream
	abortAt    time.Time // when this side aborted; zero if it has not
	broken     error
}

func (r *relay) fail(err error) {
	r.mu.Lock()
	if r.broken == nil {
		r.broken = err
	}
	r.mu.Unlock()
	// Closing both unblocks the other goroutine wherever it waits.
	_ = r.c.Close()
	_ = r.local.Close()
}

func (r *relay) failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.broken != nil
}

// ---- uplink: local → peer ----

func (r *relay) uplink() {
	defer close(r.upDone)
	var clean bool
	var err error
	if r.opt.Zstd {
		clean, err = r.uplinkZstd()
	} else {
		clean, err = r.uplinkPlain()
	}
	if err != nil {
		r.fail(fmt.Errorf("send stream data: %w", err))
		return
	}
	term := proto.TypeRST
	if clean {
		term = proto.TypeEOF
	}
	if err := r.c.WriteFrame(term, r.serial, nil); err != nil {
		r.fail(fmt.Errorf("send %s: %w", proto.TypeName(term), err))
		return
	}
	r.mu.Lock()
	r.upFinished = true
	if clean {
		r.sentEOF = true
	} else {
		r.sentRST = true
		r.startAbortLocked()
	}
	// The downlink may have given up on local while our EOF was on its
	// way; it left the late RST to us then.
	needLate := clean && r.localDead && !r.sentRST && r.peerTerm == 0
	if needLate {
		r.sentRST = true
		r.startAbortLocked()
	}
	if r.peerTerm != 0 {
		// The downlink waits for this; wake it.
		_ = r.c.SetReadDeadline(time.Unix(1, 0))
	}
	r.mu.Unlock()
	if needLate {
		if err := r.c.WriteFrame(proto.TypeRST, r.serial, nil); err != nil {
			r.fail(fmt.Errorf("send late RST: %w", err))
		}
	}
}

// uplinkPlain reports whether local reached a clean EOF, or a tunnel error.
func (r *relay) uplinkPlain() (bool, error) {
	bp := secure.GetFrameBuffer()
	defer secure.PutFrameBuffer(bp)
	buf := *bp
	for {
		n, rerr := r.local.Read(buf[proto.BodyOffset : proto.BodyOffset+proto.MaxBody])
		if n > 0 {
			r.sent += int64(n)
			r.st.RawSent.Add(int64(n))
			if err := r.c.WritePrepared(buf, proto.TypeData, r.serial, n); err != nil {
				return false, err
			}
		}
		if rerr != nil {
			return rerr == io.EOF && !r.failed(), nil
		}
	}
}

func (r *relay) uplinkZstd() (bool, error) {
	bp := secure.GetFrameBuffer()
	defer secure.PutFrameBuffer(bp)
	cw := &chunkWriter{c: r.c, serial: r.serial, buf: *bp, st: r.st}
	enc, err := compress.NewEncoder(r.opt.Level, cw)
	if err != nil {
		return false, err
	}
	defer compress.PutEncoder(r.opt.Level, enc)

	rp := secure.GetFrameBuffer()
	defer secure.PutFrameBuffer(rp)
	rbuf := (*rp)[:zstdReadLen]
	for {
		n, rerr := r.local.Read(rbuf)
		if n > 0 {
			r.sent += int64(n)
			r.st.RawSent.Add(int64(n))
			start, net0 := time.Now(), cw.netNanos
			if _, err := enc.Write(rbuf[:n]); err != nil {
				return false, errors.Join(cw.err, err)
			}
			if err := enc.Flush(); err != nil {
				return false, errors.Join(cw.err, err)
			}
			r.st.EncodeNanos.Add(int64(time.Since(start)) - (cw.netNanos - net0))
			if err := cw.Flush(); err != nil {
				return false, err
			}
		}
		if rerr != nil {
			if rerr != io.EOF || r.failed() {
				return false, nil
			}
			// Close writes the final block, which lets the peer's decoder
			// end cleanly at our EOF.
			start, net0 := time.Now(), cw.netNanos
			if err := enc.Close(); err != nil {
				return false, errors.Join(cw.err, err)
			}
			r.st.EncodeNanos.Add(int64(time.Since(start)) - (cw.netNanos - net0))
			return true, cw.Flush()
		}
	}
}

// chunkWriter gathers encoder output into DATA frames of at most MaxBody.
type chunkWriter struct {
	c      *Conn
	serial uint32
	buf    []byte
	n      int
	err    error
	st     *Stats
	// netNanos is the time spent writing frames, which the uplink takes
	// out of the encoder's time.
	netNanos int64
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	total := len(p)
	for len(p) > 0 {
		k := copy(w.buf[proto.BodyOffset+w.n:proto.BodyOffset+proto.MaxBody], p)
		w.n += k
		p = p[k:]
		if w.n == proto.MaxBody {
			if err := w.Flush(); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *chunkWriter) Flush() error {
	if w.err != nil || w.n == 0 {
		return w.err
	}
	start := time.Now()
	w.err = w.c.WritePrepared(w.buf, proto.TypeData, w.serial, w.n)
	w.netNanos += int64(time.Since(start))
	w.st.WireSent.Add(int64(w.n))
	w.n = 0
	return w.err
}

// ---- downlink: peer → local, on the reading goroutine ----

func (r *relay) downlink() {
	fr := &frameReader{r: r}
	var src io.Reader = fr
	if r.opt.Zstd {
		dec, err := compress.NewDecoder(fr)
		if err != nil {
			r.fail(err)
			return
		}
		defer compress.PutDecoder(dec)
		src = dec
	}
	bp := secure.GetFrameBuffer()
	defer secure.PutFrameBuffer(bp)
	buf := (*bp)[:copyBufLen]

	// Phase one: until the peer's terminal frame.
	for {
		r.mu.Lock()
		dead := r.localDead || r.sentRST
		r.mu.Unlock()
		if dead && src != io.Reader(fr) {
			// Aborting: discard raw frames, the decoder is no use now.
			src = fr
		}
		decoding := src != io.Reader(fr)
		var start time.Time
		var net0 int64
		if decoding {
			start, net0 = time.Now(), fr.netNanos
		}
		n, err := src.Read(buf)
		if decoding {
			r.st.DecodeNanos.Add(int64(time.Since(start)) - (fr.netNanos - net0))
		}
		if n > 0 && !dead {
			r.received += int64(n)
			r.st.RawReceived.Add(int64(n))
			if _, werr := r.local.Write(buf[:n]); werr != nil {
				r.abortLocal()
			}
		}
		if err == nil {
			continue
		}
		if fr.err != nil {
			r.fail(fr.err)
			return
		}
		if fr.term == 0 {
			// The decoder failed on data the peer sent.
			r.fail(protocolErr("zstd: %v", err))
			return
		}
		if fr.term == proto.TypeEOF && err != io.EOF && src != io.Reader(fr) {
			// EOF in the middle of a zstd block.
			r.fail(protocolErr("stream ended inside a zstd block: %v", err))
			return
		}
		break
	}

	r.mu.Lock()
	if r.peerRST {
		r.mu.Unlock()
		r.abortLocal()
	} else {
		r.mu.Unlock()
		closeWrite(r.local)
	}

	// Phase two: the peer has ended its direction; wait for the uplink to
	// end ours. Keep reading meanwhile: the peer may abort after its EOF,
	// and answers PINGs.
	for {
		r.mu.Lock()
		if r.upFinished || r.broken != nil {
			r.mu.Unlock()
			return
		}
		_ = r.c.SetReadDeadline(time.Time{})
		r.mu.Unlock()

		typ, serial, body, err := r.c.ReadFrame()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			r.fail(fmt.Errorf("read: %w", err))
			return
		}
		if r.c.HandleConnFrame(typ, body) || isLateRST(typ, serial, r.serial) {
			continue
		}
		if serial != r.serial {
			r.fail(protocolErr("%s for stream %d during stream %d", proto.TypeName(typ), serial, r.serial))
			return
		}
		if typ == proto.TypeRST && !r.peerRST {
			r.mu.Lock()
			r.peerRST = true
			r.mu.Unlock()
			r.abortLocal()
			continue
		}
		r.fail(protocolErr("%s after the peer's terminal frame", proto.TypeName(typ)))
		return
	}
}

// abortLocal closes the local socket because the stream is being aborted:
// the peer reset it, or local can no longer take data. If our direction
// already ended with EOF, the uplink is gone, so the peer is told with a
// late RST from here; otherwise the uplink's next read fails and it sends
// RST itself.
func (r *relay) abortLocal() {
	r.mu.Lock()
	if r.localDead {
		r.mu.Unlock()
		return
	}
	r.localDead = true
	_ = r.local.Close()
	// From now on the peer's data is discarded, within the drain budget.
	r.startAbortLocked()
	needLate := r.upFinished && r.sentEOF && !r.sentRST && r.peerTerm == 0
	if needLate {
		r.sentRST = true
	}
	r.mu.Unlock()
	if needLate {
		_ = r.c.SetWriteDeadline(time.Now().Add(lateRSTTimeout))
		err := r.c.WriteFrame(proto.TypeRST, r.serial, nil)
		_ = r.c.SetWriteDeadline(time.Time{})
		if err != nil {
			r.fail(fmt.Errorf("send late RST: %w", err))
		}
	}
}

// startAbortLocked starts the drain budget. r.mu must be held.
func (r *relay) startAbortLocked() {
	if !r.abortAt.IsZero() {
		return
	}
	r.abortAt = time.Now()
	if r.peerTerm == 0 {
		_ = r.c.SetReadDeadline(r.abortAt.Add(r.opt.DrainTimeout))
	}
}

// frameReader yields the DATA of the stream until the peer's terminal
// frame, handling connection frames in between.
type frameReader struct {
	r       *relay
	cur     []byte
	term    byte
	err     error
	drained int64
	// netNanos is the time spent reading frames, which the downlink takes
	// out of the decoder's time.
	netNanos int64
}

var errPeerReset = errors.New("stream reset by peer")

func (f *frameReader) Read(p []byte) (int, error) {
	r := f.r
	for {
		if len(f.cur) > 0 {
			n := copy(p, f.cur)
			f.cur = f.cur[n:]
			return n, nil
		}
		if f.err != nil {
			return 0, f.err
		}
		switch f.term {
		case proto.TypeEOF:
			return 0, io.EOF
		case proto.TypeRST:
			return 0, errPeerReset
		}
		var start time.Time
		if r.opt.Zstd {
			start = time.Now()
		}
		typ, serial, body, err := r.c.ReadFrame()
		if r.opt.Zstd {
			f.netNanos += int64(time.Since(start))
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				r.mu.Lock()
				expired := !r.abortAt.IsZero() && time.Since(r.abortAt) >= r.opt.DrainTimeout
				broken := r.broken
				r.mu.Unlock()
				if broken != nil {
					f.err = broken
					return 0, f.err
				}
				if expired {
					f.err = fmt.Errorf("peer did not end the stream within %v of the abort", r.opt.DrainTimeout)
					return 0, f.err
				}
				continue
			}
			f.err = fmt.Errorf("read: %w", err)
			return 0, f.err
		}
		if r.c.HandleConnFrame(typ, body) || isLateRST(typ, serial, r.serial) {
			continue
		}
		if serial != r.serial {
			f.err = protocolErr("%s for stream %d during stream %d", proto.TypeName(typ), serial, r.serial)
			return 0, f.err
		}
		switch typ {
		case proto.TypeData:
			r.mu.Lock()
			aborting := !r.abortAt.IsZero()
			r.mu.Unlock()
			if aborting {
				f.drained += int64(len(body))
				if f.drained > r.opt.DrainBytes {
					f.err = fmt.Errorf("peer sent over %d bytes after the abort", r.opt.DrainBytes)
					return 0, f.err
				}
			}
			f.cur = body
			if r.opt.Zstd {
				r.st.WireReceived.Add(int64(len(body)))
			}
		case proto.TypeEOF, proto.TypeRST:
			f.term = typ
			r.mu.Lock()
			r.peerTerm = typ
			if typ == proto.TypeRST {
				r.peerRST = true
			}
			r.mu.Unlock()
		default:
			f.err = protocolErr("unexpected %s during a stream", proto.TypeName(typ))
			return 0, f.err
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	// Without half-close the best we can do is end the stream.
	_ = c.Close()
}

// isLateRST reports a late RST for the stream before this one, which the
// peer may send before it sees that stream's end; it refers to a finished
// stream and is ignored.
func isLateRST(typ byte, serial, current uint32) bool {
	return typ == proto.TypeRST && serial == current-1
}
