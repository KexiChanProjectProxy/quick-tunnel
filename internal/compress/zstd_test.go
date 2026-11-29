package compress

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"
)

// chunks is an io.Reader fed one byte slice at a time, like DATA frames,
// which ends with io.EOF once closed.
type chunks struct {
	ch  chan []byte
	cur []byte
}

func newChunks() *chunks { return &chunks{ch: make(chan []byte, 1024)} }

func (c *chunks) Write(p []byte) (int, error) {
	c.ch <- append([]byte(nil), p...)
	return len(p), nil
}

func (c *chunks) Read(p []byte) (int, error) {
	for len(c.cur) == 0 {
		b, ok := <-c.ch
		if !ok {
			return 0, io.EOF
		}
		c.cur = b
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

func (c *chunks) close() { close(c.ch) }

// A flushed write must be readable without any further input: interactive
// traffic depends on it.
func TestFlushIsReadableAtOnce(t *testing.T) {
	for _, level := range []Level{LevelFastest, LevelDefault, LevelBetter} {
		t.Run(level.String(), func(t *testing.T) {
			pipe := newChunks()
			enc, err := NewEncoder(level, pipe)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := NewDecoder(pipe)
			if err != nil {
				t.Fatal(err)
			}
			for _, msg := range []string{"a", "hello world", string(bytes.Repeat([]byte("abc"), 5000))} {
				if _, err := enc.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
				if err := enc.Flush(); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(msg))
				done := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(dec, got)
					done <- err
				}()
				select {
				case err := <-done:
					if err != nil || string(got) != msg {
						t.Fatalf("read %q, %v", got, err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("flushed data was not readable without more input")
				}
			}
			if err := enc.Close(); err != nil {
				t.Fatal(err)
			}
			pipe.close()
			if n, err := dec.Read(make([]byte, 10)); n != 0 || err != io.EOF {
				t.Fatalf("after Close: %d, %v", n, err)
			}
			PutEncoder(level, enc)
			PutDecoder(dec)
		})
	}
}

func TestEmptyStreamEndsCleanly(t *testing.T) {
	pipe := newChunks()
	enc, _ := NewEncoder(LevelFastest, pipe)
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	pipe.close()
	dec, _ := NewDecoder(pipe)
	if n, err := dec.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("empty stream: %d, %v", n, err)
	}
	PutEncoder(LevelFastest, enc)
	PutDecoder(dec)
}

// The end of input in the middle of a block must not look like a clean end.
func TestTruncatedStreamIsAnError(t *testing.T) {
	var buf bytes.Buffer
	enc, _ := NewEncoder(LevelFastest, &buf)
	payload := make([]byte, 50000)
	_, _ = rand.Read(payload)
	_, _ = enc.Write(payload)
	_ = enc.Close()
	whole := buf.Bytes()
	dec, _ := NewDecoder(bytes.NewReader(whole[:len(whole)/2]))
	_, err := io.ReadAll(dec)
	if err == nil {
		t.Fatal("a truncated stream decoded without error")
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Logf("truncation error: %v", err)
	}
	PutEncoder(LevelFastest, enc)
	PutDecoder(dec)
}

// Pooled encoders and decoders must carry no state from one stream to the
// next.
func TestPoolReuse(t *testing.T) {
	for i := range 2000 {
		var buf bytes.Buffer
		enc, err := NewEncoder(LevelFastest, &buf)
		if err != nil {
			t.Fatal(err)
		}
		msg := bytes.Repeat([]byte{byte(i)}, 100+i)
		_, _ = enc.Write(msg)
		_ = enc.Flush()
		_ = enc.Close()
		PutEncoder(LevelFastest, enc)
		dec, err := NewDecoder(&buf)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(dec)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("stream %d: %d bytes, %v", i, len(got), err)
		}
		PutDecoder(dec)
	}
}

func BenchmarkEncoderFlush(b *testing.B) {
	text := bytes.Repeat([]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n"), 500)
	enc, _ := NewEncoder(LevelFastest, io.Discard)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = enc.Write(text)
		_ = enc.Flush()
	}
}

// BenchmarkStreamMemory reports the heap one encoder and one decoder pair
// takes, the cost of a compressed stream on each side.
func BenchmarkStreamMemory(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		pipe := newChunks()
		enc, _ := NewEncoder(LevelFastest, pipe)
		dec, _ := NewDecoder(pipe)
		_, _ = enc.Write(bytes.Repeat([]byte("x"), 200000))
		_ = enc.Close()
		pipe.close()
		_, _ = io.Copy(io.Discard, dec)
		enc.Close()
		dec.Close()
	}
}

func TestCodecStats(t *testing.T) {
	before := ReadStats()
	enc, err := NewEncoder(LevelBetter, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewDecoder(bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	mid := ReadStats()
	if got := mid.Encoders[LevelBetter].Active - before.Encoders[LevelBetter].Active; got != 1 {
		t.Fatalf("active encoders grew by %d, want 1", got)
	}
	if got := mid.DecActive - before.DecActive; got != 1 {
		t.Fatalf("active decoders grew by %d, want 1", got)
	}
	_ = enc.Close()
	PutEncoder(LevelBetter, enc)
	PutDecoder(dec)
	after := ReadStats()
	if after.Encoders[LevelBetter].Active != before.Encoders[LevelBetter].Active || after.DecActive != before.DecActive {
		t.Fatalf("codecs still active after their return: %+v", after)
	}
	if after.Encoders[LevelBetter].Idle == 0 || after.DecIdle == 0 {
		t.Fatalf("returned codecs not idle in the pool: %+v", after)
	}
}
