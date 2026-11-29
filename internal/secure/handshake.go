package secure

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/flynn/noise"
)

// HandshakeTimeout bounds a handshake when the caller's context has no
// earlier deadline.
const HandshakeTimeout = 10 * time.Second

// readBufferLen is the bufio size in front of every connection. Frames
// larger than it are read straight into their own buffer; it only saves the
// separate read of each frame's length prefix.
const readBufferLen = 4096

// Prologue binds a handshake to the protocol version and the transport, so
// that a message recorded on one transport cannot be replayed on another.
func Prologue(transport string) []byte {
	return []byte("quick-tunnel/v1/" + transport)
}

// ClientConfig configures the initiator.
type ClientConfig struct {
	Suite        Suite
	Static       noise.DHKey
	ServerPublic []byte
	Transport    string
}

// Client runs the initiator side of Noise_IK over raw, sending hello as the
// encrypted payload of the first message, and returns the session and the
// server's reply payload. It does not close raw on failure.
func Client(ctx context.Context, raw net.Conn, cfg ClientConfig, hello []byte) (*Conn, []byte, error) {
	cs, err := cfg.Suite.CipherSuite()
	if err != nil {
		return nil, nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cs,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		Prologue:      Prologue(cfg.Transport),
		StaticKeypair: cfg.Static,
		PeerStatic:    cfg.ServerPublic,
	})
	if err != nil {
		return nil, nil, err
	}
	clear := setHandshakeDeadline(ctx, raw)
	defer clear()

	msg1, _, _, err := hs.WriteMessage(make([]byte, 2, 2+96+len(hello)+16), hello)
	if err != nil {
		return nil, nil, err
	}
	binary.BigEndian.PutUint16(msg1, uint16(len(msg1)-2))
	if _, err := raw.Write(msg1); err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(raw, readBufferLen)
	msg2, err := readHandshakeMessage(br)
	if err != nil {
		return nil, nil, fmt.Errorf("secure: read handshake reply: %w", err)
	}
	reply, send, recv, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, nil, fmt.Errorf("secure: handshake: %w", err)
	}
	if send == nil || recv == nil {
		return nil, nil, errors.New("secure: handshake did not complete")
	}
	// Split returns the initiator-to-responder state first for both roles.
	return newConn(raw, br, send, recv, cfg.ServerPublic), reply, nil
}

// Authorizer decides whether to accept a client from its authenticated
// static key and its first payload, and returns the reply payload. It runs
// before the server answers, so a rejected client learns nothing.
type Authorizer func(peerStatic, hello []byte) (reply []byte, err error)

// ServerConfig configures the responder.
type ServerConfig struct {
	Suite     Suite
	Static    noise.DHKey
	Transport string
}

// Server runs the responder side of Noise_IK over raw. It does not close raw
// on failure; the caller closes it without writing anything.
func Server(ctx context.Context, raw net.Conn, cfg ServerConfig, authorize Authorizer) (*Conn, error) {
	cs, err := cfg.Suite.CipherSuite()
	if err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cs,
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		Prologue:      Prologue(cfg.Transport),
		StaticKeypair: cfg.Static,
	})
	if err != nil {
		return nil, err
	}
	clear := setHandshakeDeadline(ctx, raw)
	defer clear()

	br := bufio.NewReaderSize(raw, readBufferLen)
	msg1, err := readHandshakeMessage(br)
	if err != nil {
		return nil, fmt.Errorf("secure: read handshake: %w", err)
	}
	hello, _, _, err := hs.ReadMessage(nil, msg1)
	if err != nil {
		return nil, fmt.Errorf("secure: handshake: %w", err)
	}
	peer := append([]byte(nil), hs.PeerStatic()...)
	reply, err := authorize(peer, hello)
	if err != nil {
		return nil, err
	}
	msg2, recv, send, err := hs.WriteMessage(make([]byte, 2, 2+48+len(reply)+16), reply)
	if err != nil {
		return nil, err
	}
	if send == nil || recv == nil {
		return nil, errors.New("secure: handshake did not complete")
	}
	binary.BigEndian.PutUint16(msg2, uint16(len(msg2)-2))
	if _, err := raw.Write(msg2); err != nil {
		return nil, err
	}
	// The responder sends with the second state and receives with the first.
	return newConn(raw, br, send, recv, peer), nil
}

func readHandshakeMessage(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > noise.MaxMsgLen {
		return nil, fmt.Errorf("handshake message of %d bytes", n)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func setHandshakeDeadline(ctx context.Context, raw net.Conn) func() {
	deadline := time.Now().Add(HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	return func() {
		stop()
		_ = raw.SetDeadline(time.Time{})
	}
}
