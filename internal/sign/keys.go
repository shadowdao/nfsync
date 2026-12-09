package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// PEMType is the PEM block type of an nfsync private key file.
//
// Private key file format:
//
//	-----BEGIN NFSYNC ED25519 PRIVATE KEY-----
//	Key-Id: prod-2026
//
//	<base64 of the 32-byte ed25519 seed>
//	-----END NFSYNC ED25519 PRIVATE KEY-----
//
// The Key-Id header is optional; when present it is the key_id written into
// signatures made with this key.
const PEMType = "NFSYNC ED25519 PRIVATE KEY"

// pemKeyIDHeader is the PEM header carrying the key ID.
const pemKeyIDHeader = "Key-Id"

// maxKeyFileSize bounds what LoadPrivateKeyFile reads.
const maxKeyFileSize = 64 * 1024

// GenerateKey returns a new random ed25519 key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// MarshalPrivateKey encodes priv (with an optional keyID) in the PEM format
// described at PEMType.
func MarshalPrivateKey(priv ed25519.PrivateKey, keyID string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key length %d", len(priv))
	}
	b := &pem.Block{Type: PEMType, Bytes: priv.Seed()}
	if keyID != "" {
		b.Headers = map[string]string{pemKeyIDHeader: keyID}
	}
	return pem.EncodeToMemory(b), nil
}

// ParsePrivateKey decodes a private key in the PEM format described at
// PEMType and returns it with its key ID ("" if the file has none). The
// data must contain exactly one PEM block and nothing else but whitespace.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, string, error) {
	b, rest := pem.Decode(data)
	if b == nil {
		return nil, "", errors.New("private key: no PEM block found")
	}
	if b.Type != PEMType {
		return nil, "", fmt.Errorf("private key: PEM type %q, want %q", b.Type, PEMType)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("private key: trailing data after PEM block")
	}
	for h := range b.Headers {
		if h != pemKeyIDHeader {
			return nil, "", fmt.Errorf("private key: unknown PEM header %q", h)
		}
	}
	if len(b.Bytes) != ed25519.SeedSize {
		return nil, "", fmt.Errorf("private key: seed is %d bytes, want %d", len(b.Bytes), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(b.Bytes), b.Headers[pemKeyIDHeader], nil
}

// LoadPrivateKeyFile reads a private key file. It refuses files that are
// not regular files or that are accessible by group or other (mode & 0o077
// must be zero), like ssh does.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%s: not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, "", fmt.Errorf("%s: permissions %#o are too open; private key must not be accessible by group or other (chmod 600)", path, perm)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > maxKeyFileSize {
		return nil, "", fmt.Errorf("%s: too large for a private key file", path)
	}
	priv, keyID, err := ParsePrivateKey(data)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return priv, keyID, nil
}

// WritePrivateKeyFile writes priv to a new file at path with mode 0600. It
// fails if the file already exists.
func WritePrivateKeyFile(path string, priv ed25519.PrivateKey, keyID string) error {
	data, err := MarshalPrivateKey(priv, keyID)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// EncodePublicKey returns the base64 (std encoding) form of pub, as used in
// the agent config's signing.public_keys[].public_key.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey parses the base64 (std encoding) form of a 32-byte
// ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("public key: invalid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key: %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	if IsWeakPublicKey(raw) {
		return nil, ErrWeakKey
	}
	return ed25519.PublicKey(raw), nil
}

// ErrWeakKey is returned for a public key anyone can forge signatures for.
var ErrWeakKey = errors.New("public key: weak key (a small-order point such as all zeros): anyone could forge signatures for it")

// identityR is the encoding of the identity point (y = 1).
var identityR = [32]byte{1}

// weakKeyProbes is how many messages IsWeakPublicKey tries. A small-order
// key of order n accepts the probe signature for a message with probability
// 1/n (n <= 8), so all of them are caught with near certainty; the test
// checks every small-order encoding explicitly.
const weakKeyProbes = 64

// IsWeakPublicKey reports whether pub is a small-order point (order 1, 2,
// 4 or 8, e.g. 32 zero bytes, a likely placeholder). Signatures under such
// a key can be forged without any private key: with A of small order,
// [k]A is the identity whenever k = H(R||A||M) is a multiple of the order,
// so the signature (R = identity, S = 0) verifies for about one message in
// eight, and an attacker can vary a manifest until it does. The check uses
// exactly that forgery: for a real key it never verifies.
func IsWeakPublicKey(pub []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	var sig [ed25519.SignatureSize]byte
	copy(sig[:], identityR[:])
	for i := range weakKeyProbes {
		msg := fmt.Appendf(nil, "nfsync weak key probe %d", i)
		if ed25519.Verify(ed25519.PublicKey(pub), msg, sig[:]) {
			return true
		}
	}
	return false
}

// ParseKey builds a trusted Key from a key ID and base64 public key, e.g.
// from config.PublicKey.
func ParseKey(keyID, publicKeyB64 string) (Key, error) {
	pub, err := DecodePublicKey(publicKeyB64)
	if err != nil {
		return Key{}, fmt.Errorf("key %q: %w", keyID, err)
	}
	return Key{KeyID: keyID, Public: pub}, nil
}
