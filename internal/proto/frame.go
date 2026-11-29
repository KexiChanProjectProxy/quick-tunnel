// Package proto defines the frames exchanged inside a Noise session and the
// encoding of their bodies.
//
// Every Noise transport message carries exactly one frame. Its plaintext is
//
//	[type u8][serial u32 big-endian][body]
//
// The serial numbers the streams of a work connection. It is zero on frames
// that do not belong to a stream (PING, PONG, RETIRE and the control frames).
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Frame types.
const (
	// Stream frames, carried on work connections.
	TypeOpen    byte = 0x01 // server → client: open a stream; body is OpenBody
	TypeOpenAck byte = 0x02 // client → server: dial result; body is one status byte
	TypeData    byte = 0x03 // stream bytes, compressed when the proxy uses zstd
	TypeEOF     byte = 0x04 // terminal frame: clean end of this direction
	TypeRST     byte = 0x05 // terminal frame: abort of this direction

	// Connection frames, valid on both connection roles.
	TypePing   byte = 0x10 // body is 8 bytes the receiver echoes in PONG
	TypePong   byte = 0x11
	TypeRetire byte = 0x12 // do not open new streams here; close once idle

	// Control frames, carried on the control connection; bodies are JSON.
	TypeRegister    byte = 0x20 // client → server: Register
	TypeRegisterAck byte = 0x21 // server → client: RegisterAck
	TypeNeedConns   byte = 0x22 // server → client: NeedConns
	// TypeStats carries the client's ClientStats. A client sends it only
	// to a server whose Welcome lists FeatureStats.
	TypeStats byte = 0x23 // client → server: ClientStats
)

// HeaderLen is the length of the frame header inside the plaintext.
const HeaderLen = 5

// MaxNoiseMessage is the largest Noise message, tag included.
const MaxNoiseMessage = 65535

// TagLen is the AEAD tag length of every supported cipher.
const TagLen = 16

// MaxBody is the largest frame body: a Noise message less the tag and the
// frame header.
const MaxBody = MaxNoiseMessage - TagLen - HeaderLen

// FrameBufferLen is the size of a buffer that holds one whole frame on the
// wire: the two-byte length prefix, the header, the largest body and the tag.
const FrameBufferLen = 2 + HeaderLen + MaxBody + TagLen

// BodyOffset is where the body starts in a frame buffer.
const BodyOffset = 2 + HeaderLen

// OpenAck status codes.
const (
	AckOK         byte = 0
	AckDialFailed byte = 1
	AckNoProxy    byte = 2
)

// PutHeader writes the frame header into b, which must hold HeaderLen bytes.
func PutHeader(b []byte, typ byte, serial uint32) {
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:5], serial)
}

// ParseHeader splits a decrypted plaintext into its header fields and body.
func ParseHeader(p []byte) (typ byte, serial uint32, body []byte, err error) {
	if len(p) < HeaderLen {
		return 0, 0, nil, fmt.Errorf("proto: frame of %d bytes is shorter than its header", len(p))
	}
	return p[0], binary.BigEndian.Uint32(p[1:5]), p[HeaderLen:], nil
}

// TypeName names a frame type for logs and errors.
func TypeName(typ byte) string {
	switch typ {
	case TypeOpen:
		return "OPEN"
	case TypeOpenAck:
		return "OPEN_ACK"
	case TypeData:
		return "DATA"
	case TypeEOF:
		return "EOF"
	case TypeRST:
		return "RST"
	case TypePing:
		return "PING"
	case TypePong:
		return "PONG"
	case TypeRetire:
		return "RETIRE"
	case TypeRegister:
		return "REGISTER"
	case TypeRegisterAck:
		return "REGISTER_ACK"
	case TypeNeedConns:
		return "NEED_CONNS"
	case TypeStats:
		return "STATS"
	default:
		return fmt.Sprintf("0x%02x", typ)
	}
}

// OpenBody is the body of an OPEN frame.
type OpenBody struct {
	Proxy    string
	UserAddr string
}

// ErrShortBody reports a frame body too short for its type.
var ErrShortBody = errors.New("proto: frame body too short")

// Marshal appends the encoded body to dst.
func (o OpenBody) Marshal(dst []byte) []byte {
	dst = appendString(dst, o.Proxy)
	return appendString(dst, o.UserAddr)
}

// Unmarshal decodes an OPEN body.
func (o *OpenBody) Unmarshal(b []byte) error {
	var err error
	if o.Proxy, b, err = readString(b); err != nil {
		return err
	}
	o.UserAddr, _, err = readString(b)
	return err
}

func appendString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...)
}

func readString(b []byte) (string, []byte, error) {
	if len(b) < 2 {
		return "", nil, ErrShortBody
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return "", nil, ErrShortBody
	}
	return string(b[2 : 2+n]), b[2+n:], nil
}
