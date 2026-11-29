// Package secure runs a Noise_IK handshake over any byte stream and then
// carries proto frames as Noise transport messages.
package secure

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/flynn/noise"
)

// Suite names a Noise cipher suite. Both ends of a deployment must use the
// same one: the suite name is mixed into the handshake hash, so a mismatch
// fails the handshake.
type Suite string

const (
	// SuiteAESGCM is fastest on CPUs with AES instructions (amd64, most
	// arm64 servers).
	SuiteAESGCM Suite = "aesgcm"
	// SuiteChaChaPoly is faster on CPUs without AES instructions.
	SuiteChaChaPoly Suite = "chachapoly"
)

// CipherSuite returns the Noise cipher suite for s; the empty suite is
// SuiteAESGCM.
func (s Suite) CipherSuite() (noise.CipherSuite, error) {
	switch s {
	case SuiteAESGCM, "":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256), nil
	case SuiteChaChaPoly:
		return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s), nil
	default:
		return nil, fmt.Errorf("secure: unknown cipher suite %q (want aesgcm or chachapoly)", string(s))
	}
}

// Keypair is a static Curve25519 key pair.
type Keypair = noise.DHKey

// KeyLen is the length of a Curve25519 key.
const KeyLen = 32

// GenerateKeypair returns a new static key pair.
func GenerateKeypair() (noise.DHKey, error) {
	return noise.DH25519.GenerateKeypair(rand.Reader)
}

// KeypairFromPrivate derives the key pair of a private key.
func KeypairFromPrivate(private []byte) (noise.DHKey, error) {
	if len(private) != KeyLen {
		return noise.DHKey{}, fmt.Errorf("secure: private key is %d bytes, want %d", len(private), KeyLen)
	}
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return noise.DHKey{}, err
	}
	return noise.DHKey{
		Private: append([]byte(nil), private...),
		Public:  key.PublicKey().Bytes(),
	}, nil
}

// EncodeKey encodes a key in standard base64, the form used in config files.
func EncodeKey(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

// DecodeKey decodes a base64 key (standard or URL alphabet, padded or not).
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != KeyLen {
				return nil, fmt.Errorf("secure: key is %d bytes, want %d", len(b), KeyLen)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("secure: key is not base64")
}
