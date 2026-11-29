// Package compress provides pooled streaming zstd encoders and decoders for
// the streams of the tunnel.
//
// Each stream with zstd on gets one encoder for the bytes it sends and one
// decoder for the bytes it receives. The encoder is flushed after every
// local read, so interactive traffic is not delayed, and closed at the end of
// the stream, which writes the final block the decoder needs to end cleanly.
package compress

import (
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Window is the zstd window of every stream. It is a protocol constant: the
// decoder refuses frames that declare a larger window, so both ends must
// agree on it.
const Window = 128 << 10

// Level is a compression level a proxy may ask for.
type Level int

const (
	LevelFastest Level = iota
	LevelDefault
	LevelBetter
	numLevels
)

// ParseLevel parses a level name; the empty name is LevelFastest.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(s) {
	case "", "fastest":
		return LevelFastest, nil
	case "default":
		return LevelDefault, nil
	case "better":
		return LevelBetter, nil
	default:
		return 0, fmt.Errorf("compress: unknown zstd level %q (want fastest, default or better)", s)
	}
}

func (l Level) String() string {
	switch l {
	case LevelDefault:
		return "default"
	case LevelBetter:
		return "better"
	default:
		return "fastest"
	}
}

func (l Level) encoderLevel() zstd.EncoderLevel {
	switch l {
	case LevelDefault:
		return zstd.SpeedDefault
	case LevelBetter:
		return zstd.SpeedBetterCompression
	default:
		return zstd.SpeedFastest
	}
}

// poolCap bounds the idle encoders and decoders kept per level. Pools are
// bounded free lists rather than sync.Pool, which drops its objects at every
// garbage collection and would rebuild these large objects under churn.
const poolCap = 64

var (
	encoders [numLevels]chan *zstd.Encoder
	decoders = make(chan *zstd.Decoder, poolCap)
)

func init() {
	for i := range encoders {
		encoders[i] = make(chan *zstd.Encoder, poolCap)
	}
}

// NewEncoder returns an encoder at level writing to w, taken from the pool
// when one is idle. Give it back with PutEncoder after Close.
func NewEncoder(level Level, w io.Writer) (*zstd.Encoder, error) {
	if level < 0 || level >= numLevels {
		level = LevelFastest
	}
	select {
	case enc := <-encoders[level]:
		enc.Reset(w)
		return enc, nil
	default:
	}
	return zstd.NewWriter(w,
		zstd.WithEncoderLevel(level.encoderLevel()),
		zstd.WithWindowSize(Window),
		// Encode and write each block synchronously in Write and Flush;
		// the default concurrency spawns a goroutine per block.
		zstd.WithEncoderConcurrency(1),
		// Without it the history buffer is raised to 1 MiB.
		zstd.WithLowerEncoderMem(true),
		// The AEAD already authenticates every byte.
		zstd.WithEncoderCRC(false),
	)
}

// PutEncoder returns an encoder to the pool for level. It drops the
// encoder's reference to its last writer so the pool does not pin it.
func PutEncoder(level Level, enc *zstd.Encoder) {
	if enc == nil {
		return
	}
	if level < 0 || level >= numLevels {
		level = LevelFastest
	}
	enc.Reset(io.Discard)
	select {
	case encoders[level] <- enc:
	default:
	}
}

// NewDecoder returns a decoder reading from r, taken from the pool when one
// is idle. Give it back with PutDecoder; never Close it.
func NewDecoder(r io.Reader) (*zstd.Decoder, error) {
	select {
	case dec := <-decoders:
		if err := dec.Reset(r); err != nil {
			return nil, err
		}
		return dec, nil
	default:
	}
	return zstd.NewReader(r,
		// Decode synchronously in Read: no goroutines, no read-ahead
		// beyond the block being returned.
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(Window),
		zstd.WithDecoderMaxMemory(64<<20),
	)
}

// PutDecoder parks a decoder in the pool.
func PutDecoder(dec *zstd.Decoder) {
	if dec == nil {
		return
	}
	if err := dec.Reset(nil); err != nil {
		dec.Close()
		return
	}
	select {
	case decoders <- dec:
	default:
		dec.Close()
	}
}
