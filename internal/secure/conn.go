package secure

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
)

// Conn carries proto frames over an established Noise session.
//
// Reads must come from one goroutine at a time. Writes may come from any
// goroutine; they are serialised by a mutex because a CipherState's nonce
// counter is not safe for concurrent use.
type Conn struct {
	raw        net.Conn
	br         *bufio.Reader
	send, recv *noise.CipherState
	peerStatic []byte

	// held is the pooled buffer holding the frame being read, or the body
	// ReadFrame last returned. partial is set while a frame is only partly
	// read; hdrN, msgLen and bodyN record how far.
	held    *[]byte
	hdr     [2]byte
	partial bool
	hdrN    int
	msgLen  int
	bodyN   int

	wmu   sync.Mutex
	small []byte // write buffer for small frames, guarded by wmu
}

const smallBodyLen = 256

var framePool = sync.Pool{New: func() any {
	b := make([]byte, proto.FrameBufferLen)
	return &b
}}

// GetFrameBuffer returns a pooled buffer of proto.FrameBufferLen bytes, laid
// out for WritePrepared: the body goes at proto.BodyOffset.
func GetFrameBuffer() *[]byte { return framePool.Get().(*[]byte) }

// PutFrameBuffer returns a buffer from GetFrameBuffer to the pool.
func PutFrameBuffer(b *[]byte) { framePool.Put(b) }

func newConn(raw net.Conn, br *bufio.Reader, send, recv *noise.CipherState, peerStatic []byte) *Conn {
	return &Conn{
		raw:        raw,
		br:         br,
		send:       send,
		recv:       recv,
		peerStatic: peerStatic,
		small:      make([]byte, 2+proto.HeaderLen+smallBodyLen+proto.TagLen),
	}
}

// PeerStatic is the peer's static public key, authenticated by the handshake.
func (c *Conn) PeerStatic() []byte { return c.peerStatic }

// Raw is the underlying transport connection.
func (c *Conn) Raw() net.Conn { return c.raw }

func (c *Conn) Close() error                       { return c.raw.Close() }
func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// ErrBodyTooLarge reports a frame body over proto.MaxBody.
var ErrBodyTooLarge = errors.New("secure: frame body too large")

// ReadFrame reads and decrypts the next frame. The body stays valid until
// the next ReadFrame or Release.
//
// A read deadline may interrupt ReadFrame at any point, also in the middle of
// a frame: the bytes read so far are kept and the next call resumes the same
// frame. Callers use deadlines to wake the reading goroutine.
func (c *Conn) ReadFrame() (typ byte, serial uint32, body []byte, err error) {
	if !c.partial {
		c.Release()
		c.partial = true
	}
	for c.hdrN < 2 {
		n, err := c.br.Read(c.hdr[c.hdrN:])
		c.hdrN += n
		if err != nil {
			if err == io.EOF && c.hdrN > 0 {
				err = io.ErrUnexpectedEOF
			}
			return 0, 0, nil, err
		}
	}
	if c.held == nil {
		c.msgLen = int(binary.BigEndian.Uint16(c.hdr[:]))
		if c.msgLen < proto.HeaderLen+proto.TagLen {
			return 0, 0, nil, fmt.Errorf("secure: message of %d bytes is shorter than a frame", c.msgLen)
		}
		c.held = GetFrameBuffer()
	}
	buf := (*c.held)[:c.msgLen]
	for c.bodyN < c.msgLen {
		n, err := c.br.Read(buf[c.bodyN:])
		c.bodyN += n
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, 0, nil, err
		}
	}
	c.partial, c.hdrN, c.bodyN = false, 0, 0
	plain, err := c.recv.Decrypt(buf[:0], nil, buf)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("secure: decrypt: %w", err)
	}
	return proto.ParseHeader(plain)
}

// Release returns the buffer of the last frame read to the pool early, when
// the reader is done with its body before reading the next frame.
func (c *Conn) Release() {
	if c.held != nil && !c.partial {
		PutFrameBuffer(c.held)
		c.held = nil
	}
}

// WriteFrame encrypts and writes one frame.
func (c *Conn) WriteFrame(typ byte, serial uint32, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeFrameLocked(typ, serial, body)
}

// TryWriteFrame writes a frame only if no other write is in progress, and
// reports whether it did. Goroutines that must never block behind a stalled
// write, such as a connection's reader answering a PING, use it.
func (c *Conn) TryWriteFrame(typ byte, serial uint32, body []byte) (bool, error) {
	if !c.wmu.TryLock() {
		return false, nil
	}
	defer c.wmu.Unlock()
	return true, c.writeFrameLocked(typ, serial, body)
}

func (c *Conn) writeFrameLocked(typ byte, serial uint32, body []byte) error {
	if len(body) > proto.MaxBody {
		return ErrBodyTooLarge
	}
	if len(body) <= smallBodyLen {
		copy(c.small[proto.BodyOffset:], body)
		return c.sealAndWrite(c.small, typ, serial, len(body))
	}
	bp := GetFrameBuffer()
	defer PutFrameBuffer(bp)
	copy((*bp)[proto.BodyOffset:], body)
	return c.sealAndWrite(*bp, typ, serial, len(body))
}

// WritePrepared writes a frame whose body the caller already placed at
// buf[proto.BodyOffset:proto.BodyOffset+n], encrypting it in place. buf must
// have room for the tag after the body, as a buffer from GetFrameBuffer has.
func (c *Conn) WritePrepared(buf []byte, typ byte, serial uint32, n int) error {
	if n > proto.MaxBody {
		return ErrBodyTooLarge
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.sealAndWrite(buf, typ, serial, n)
}

func (c *Conn) sealAndWrite(buf []byte, typ byte, serial uint32, n int) error {
	proto.PutHeader(buf[2:], typ, serial)
	plainEnd := proto.BodyOffset + n
	sealed, err := c.send.Encrypt(buf[2:2], nil, buf[2:plainEnd])
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint16(buf, uint16(len(sealed)))
	_, err = c.raw.Write(buf[:2+len(sealed)])
	return err
}
