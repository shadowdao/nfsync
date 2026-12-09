// Package sign implements detached ed25519 signatures over the raw bytes of
// the manifest (decision D5). The signature file (config.json.sig) is JSON:
//
//	{"key_id": "...", "sig": "<base64 std ed25519 signature>"}
//
// There is no canonicalization: the signed message is exactly the bytes of
// config.json, and nothing in config.json is parsed before the signature
// verifies.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxSignatureFileSize bounds the size of a signature file accepted by
// Verify. A valid one is well under 200 bytes.
const MaxSignatureFileSize = 4096

// Errors returned by Verify, for use with errors.Is.
var (
	// ErrMalformedSignature: the signature file is not a valid signature document.
	ErrMalformedSignature = errors.New("malformed signature file")
	// ErrUnknownKey: the signature names a key_id that is not trusted.
	ErrUnknownKey = errors.New("signature key_id is not trusted")
	// ErrBadSignature: the signature does not verify against the data.
	ErrBadSignature = errors.New("signature verification failed")
)

// Signature is the content of a signature file.
type Signature struct {
	// KeyID names the signing key; it must match a trusted key's KeyID.
	KeyID string `json:"key_id"`
	// Sig is the base64 (std encoding) 64-byte ed25519 signature.
	Sig string `json:"sig"`
}

// Key is a trusted public key.
type Key struct {
	KeyID  string
	Public ed25519.PublicKey
}

// Sign signs data with priv and returns the signature file bytes (compact
// JSON with a trailing newline).
func Sign(data []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	if keyID == "" {
		return nil, errors.New("sign: empty key_id")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("sign: invalid private key length %d", len(priv))
	}
	s := Signature{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))}
	out, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Verifier checks signatures against a fixed set of trusted keys. Several
// keys may be trusted at once to allow rotation. It is safe for concurrent
// use.
type Verifier struct {
	keys map[string]ed25519.PublicKey
}

// NewVerifier returns a Verifier trusting keys. It rejects an empty set,
// empty or duplicate key IDs, public keys of the wrong length and weak
// (small-order) public keys.
func NewVerifier(keys []Key) (*Verifier, error) {
	if len(keys) == 0 {
		return nil, errors.New("sign: no trusted public keys")
	}
	m := make(map[string]ed25519.PublicKey, len(keys))
	for i, k := range keys {
		if k.KeyID == "" {
			return nil, fmt.Errorf("sign: key %d: empty key_id", i)
		}
		if _, dup := m[k.KeyID]; dup {
			return nil, fmt.Errorf("sign: duplicate key_id %q", k.KeyID)
		}
		if len(k.Public) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("sign: key %q: invalid public key length %d", k.KeyID, len(k.Public))
		}
		if IsWeakPublicKey(k.Public) {
			return nil, fmt.Errorf("sign: key %q: %w", k.KeyID, ErrWeakKey)
		}
		m[k.KeyID] = bytes.Clone(k.Public)
	}
	return &Verifier{keys: m}, nil
}

// Verify checks that sigFile is a valid signature over data by a trusted
// key and returns that key's ID. data is treated as opaque bytes.
//
// The signature file is decoded strictly: it must be a single JSON object
// with exactly the fields "key_id" and "sig" (exact case, no duplicates, no
// unknown fields, no trailing data), and sig must be canonical base64 of
// exactly 64 bytes.
func (v *Verifier) Verify(data, sigFile []byte) (keyID string, err error) {
	s, err := ParseSignature(sigFile)
	if err != nil {
		return "", err
	}
	pub, ok := v.keys[s.KeyID]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownKey, s.KeyID)
	}
	raw, _ := base64.StdEncoding.Strict().DecodeString(s.Sig) // validated by ParseSignature
	if !ed25519.Verify(pub, data, raw) {
		return "", fmt.Errorf("%w (key_id %q)", ErrBadSignature, s.KeyID)
	}
	return s.KeyID, nil
}

// ParseSignature strictly decodes a signature file (see Verifier.Verify).
// Errors wrap ErrMalformedSignature.
func ParseSignature(sigFile []byte) (Signature, error) {
	bad := func(format string, a ...any) (Signature, error) {
		return Signature{}, fmt.Errorf("%w: "+format, append([]any{ErrMalformedSignature}, a...)...)
	}
	if len(sigFile) > MaxSignatureFileSize {
		return bad("larger than %d bytes", MaxSignatureFileSize)
	}
	// Token-level decode: encoding/json's struct decoding matches field
	// names case-insensitively and silently accepts duplicate keys, both of
	// which we refuse.
	dec := json.NewDecoder(bytes.NewReader(sigFile))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad("expected a JSON object")
	}
	var s Signature
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return bad("%v", err)
		}
		name, _ := tok.(string)
		if seen[name] {
			return bad("duplicate field %q", name)
		}
		seen[name] = true
		var dst *string
		switch name {
		case "key_id":
			dst = &s.KeyID
		case "sig":
			dst = &s.Sig
		default:
			return bad("unknown field %q", name)
		}
		if err := dec.Decode(dst); err != nil {
			return bad("field %q: %v", name, err)
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return bad("%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad("trailing data after object")
	}
	if s.KeyID == "" {
		return bad("missing or empty key_id")
	}
	if s.Sig == "" {
		return bad("missing or empty sig")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil {
		return bad("sig: invalid base64: %v", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return bad("sig: %d bytes, want %d", len(raw), ed25519.SignatureSize)
	}
	return s, nil
}
