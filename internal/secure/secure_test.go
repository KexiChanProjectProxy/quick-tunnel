package secure

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
)

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

type pairResult struct {
	client, server *Conn
	reply          []byte
	cerr, serr     error
	gotHello       []byte
	gotPeer        []byte
}

func handshakePair(t testing.TB, cs, ss Suite, clientKey, serverKey Keypair, allow func(peer []byte) bool) pairResult {
	t.Helper()
	ca, sa := tcpPair(t)
	var r pairResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.server, r.serr = Server(context.Background(), sa, ServerConfig{Suite: ss, Static: serverKey, Transport: "tcp"},
			func(peer, hello []byte) ([]byte, error) {
				r.gotPeer, r.gotHello = peer, append([]byte(nil), hello...)
				if !allow(peer) {
					return nil, errors.New("not allowed")
				}
				return []byte("welcome"), nil
			})
		if r.serr != nil {
			sa.Close()
		}
	}()
	r.client, r.reply, r.cerr = Client(context.Background(), ca, ClientConfig{
		Suite: cs, Static: clientKey, ServerPublic: serverKey.Public, Transport: "tcp",
	}, []byte("hello"))
	<-done
	return r
}

func mustKey(t testing.TB) Keypair {
	k, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHandshakeAndFrames(t *testing.T) {
	for _, suite := range []Suite{SuiteAESGCM, SuiteChaChaPoly} {
		t.Run(string(suite), func(t *testing.T) {
			ck, sk := mustKey(t), mustKey(t)
			r := handshakePair(t, suite, suite, ck, sk, func([]byte) bool { return true })
			if r.cerr != nil || r.serr != nil {
				t.Fatalf("handshake: client %v, server %v", r.cerr, r.serr)
			}
			if string(r.reply) != "welcome" || string(r.gotHello) != "hello" {
				t.Fatalf("payloads: reply %q hello %q", r.reply, r.gotHello)
			}
			if !bytes.Equal(r.gotPeer, ck.Public) || !bytes.Equal(r.server.PeerStatic(), ck.Public) {
				t.Fatal("server did not authenticate the client key")
			}
			// Both directions, small and maximal bodies, in place and copied.
			big := bytes.Repeat([]byte("x"), proto.MaxBody)
			for i, body := range [][]byte{nil, []byte("ping"), big} {
				if err := r.client.WriteFrame(proto.TypeData, uint32(i), body); err != nil {
					t.Fatal(err)
				}
				typ, serial, got, err := r.server.ReadFrame()
				if err != nil || typ != proto.TypeData || serial != uint32(i) || !bytes.Equal(got, body) {
					t.Fatalf("frame %d: typ %d serial %d len %d err %v", i, typ, serial, len(got), err)
				}
				bp := GetFrameBuffer()
				n := copy((*bp)[proto.BodyOffset:], body)
				if err := r.server.WritePrepared(*bp, proto.TypeEOF, 7, n); err != nil {
					t.Fatal(err)
				}
				PutFrameBuffer(bp)
				typ, serial, got, err = r.client.ReadFrame()
				if err != nil || typ != proto.TypeEOF || serial != 7 || !bytes.Equal(got, body) {
					t.Fatalf("reply %d: typ %d serial %d len %d err %v", i, typ, serial, len(got), err)
				}
			}
			if err := r.client.WriteFrame(proto.TypeData, 0, append(big, 1)); !errors.Is(err, ErrBodyTooLarge) {
				t.Fatalf("oversize body: %v", err)
			}
		})
	}
}

func TestHandshakeRejects(t *testing.T) {
	ck, sk := mustKey(t), mustKey(t)
	t.Run("unknown client gets no reply", func(t *testing.T) {
		r := handshakePair(t, SuiteAESGCM, SuiteAESGCM, ck, sk, func([]byte) bool { return false })
		if r.serr == nil || r.cerr == nil {
			t.Fatalf("want both to fail: client %v server %v", r.cerr, r.serr)
		}
		// The server closed without sending a second message.
		if !errors.Is(r.cerr, io.EOF) && !errors.Is(r.cerr, io.ErrUnexpectedEOF) {
			t.Logf("client error: %v", r.cerr)
		}
	})
	t.Run("suite mismatch", func(t *testing.T) {
		r := handshakePair(t, SuiteAESGCM, SuiteChaChaPoly, ck, sk, func([]byte) bool { return true })
		if r.serr == nil {
			t.Fatal("server accepted a handshake with another suite")
		}
	})
	t.Run("wrong server key", func(t *testing.T) {
		other := mustKey(t)
		ca, sa := tcpPair(t)
		go func() {
			_, err := Server(context.Background(), sa, ServerConfig{Static: sk, Transport: "tcp"},
				func(_, _ []byte) ([]byte, error) { return nil, nil })
			if err == nil {
				t.Error("server accepted a client that targeted another key")
			}
			sa.Close()
		}()
		_, _, err := Client(context.Background(), ca, ClientConfig{Static: ck, ServerPublic: other.Public, Transport: "tcp"}, nil)
		if err == nil {
			t.Fatal("client completed against the wrong key")
		}
	})
	t.Run("transport is bound", func(t *testing.T) {
		ca, sa := tcpPair(t)
		go func() {
			_, err := Server(context.Background(), sa, ServerConfig{Static: sk, Transport: "httpupgrade"},
				func(_, _ []byte) ([]byte, error) { return nil, nil })
			if err == nil {
				t.Error("server accepted a handshake for another transport")
			}
			sa.Close()
		}()
		_, _, _ = Client(context.Background(), ca, ClientConfig{Static: ck, ServerPublic: sk.Public, Transport: "tcp"}, nil)
	})
}

// A read deadline that fires in the middle of a frame must not lose it.
func TestReadFrameResumesAfterDeadline(t *testing.T) {
	ck, sk := mustKey(t), mustKey(t)
	r := handshakePair(t, SuiteAESGCM, SuiteAESGCM, ck, sk, func([]byte) bool { return true })
	if r.cerr != nil || r.serr != nil {
		t.Fatal(r.cerr, r.serr)
	}
	body := bytes.Repeat([]byte("abc"), 10000)
	// Encrypt a frame by hand, then dribble it out in pieces.
	bp := GetFrameBuffer()
	copy((*bp)[proto.BodyOffset:], body)
	proto.PutHeader((*bp)[2:], proto.TypeData, 0)
	sealed, err := r.client.send.Encrypt((*bp)[2:2], nil, (*bp)[2:proto.BodyOffset+len(body)])
	if err != nil {
		t.Fatal(err)
	}
	wire := append([]byte{byte(len(sealed) >> 8), byte(len(sealed))}, sealed...)
	raw := r.client.Raw()
	go func() {
		for _, cut := range []int{1, 2, 100, 5000, len(wire)} {
			cut = min(cut, len(wire))
			time.Sleep(30 * time.Millisecond)
			_, _ = raw.Write(wire[:cut])
			wire = wire[cut:]
			if len(wire) == 0 {
				return
			}
		}
	}()
	timeouts := 0
	for {
		_ = r.server.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		typ, _, got, err := r.server.ReadFrame()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			timeouts++
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if typ != proto.TypeData || !bytes.Equal(got, body) {
			t.Fatalf("resumed frame is wrong: typ %d len %d", typ, len(got))
		}
		break
	}
	if timeouts < 3 {
		t.Fatalf("only %d timeouts; the test did not split the frame", timeouts)
	}
}

func BenchmarkFrames(b *testing.B) {
	for _, suite := range []Suite{SuiteAESGCM, SuiteChaChaPoly} {
		b.Run(string(suite), func(b *testing.B) {
			ck, sk := mustKey(b), mustKey(b)
			r := handshakePair(b, suite, suite, ck, sk, func([]byte) bool { return true })
			if r.cerr != nil || r.serr != nil {
				b.Fatal(r.cerr, r.serr)
			}
			go func() {
				for {
					if _, _, _, err := r.server.ReadFrame(); err != nil {
						return
					}
				}
			}()
			bp := GetFrameBuffer()
			b.SetBytes(proto.MaxBody)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := r.client.WritePrepared(*bp, proto.TypeData, 1, proto.MaxBody); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
