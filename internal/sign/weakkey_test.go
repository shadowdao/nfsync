package sign

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"
)

// smallOrder lists encodings of the eight small-order points of
// edwards25519 (canonical, both sign bits where meaningful), plus the
// non-canonical y = p+1 encoding of the identity.
var smallOrder = []string{
	"0100000000000000000000000000000000000000000000000000000000000000", // identity
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (y = -1)
	"0000000000000000000000000000000000000000000000000000000000000000", // order 4 (y = 0), all zeros
	"0000000000000000000000000000000000000000000000000000000000000080", // order 4, other sign
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // identity, y = p+1 (non-canonical)
}

// A trusted small-order key lets anyone sign: demonstrate the forgery for
// the all-zero key (a plausible placeholder), then check that every such
// key is refused.
func TestWeakPublicKeysRejected(t *testing.T) {
	zero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 1 // R = identity, S = 0
	forged := false
	for i := range 64 {
		msg := []byte(`{"version":` + string(rune('0'+i%10)) + `}` + string(make([]byte, i)))
		if ed25519.Verify(zero, msg, sig) {
			forged = true
			break
		}
	}
	if !forged {
		t.Fatal("expected a forged signature to verify under the all-zero key (test premise)")
	}

	for _, h := range smallOrder {
		pub, _ := hex.DecodeString(h)
		if !IsWeakPublicKey(pub) {
			t.Errorf("%s not detected as weak", h)
		}
		if _, err := NewVerifier([]Key{{KeyID: "k", Public: pub}}); !errors.Is(err, ErrWeakKey) {
			t.Errorf("%s: NewVerifier err = %v, want ErrWeakKey", h, err)
		}
	}
	if _, err := DecodePublicKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); !errors.Is(err, ErrWeakKey) {
		t.Errorf("DecodePublicKey(all zeros) err = %v", err)
	}
	for range 200 {
		pub, _, _ := GenerateKey()
		if IsWeakPublicKey(pub) {
			t.Fatalf("real key %x flagged as weak", pub)
		}
	}
}
