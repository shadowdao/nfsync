package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T, id string) (Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return Key{KeyID: id, Public: pub}, priv
}

func TestSignVerify(t *testing.T) {
	k1, priv1 := newKey(t, "k1")
	k2, priv2 := newKey(t, "k2")
	_, privOther := newKey(t, "other")
	data := []byte(`{"version": 1}` + "\n")

	v, err := NewVerifier([]Key{k1, k2})
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := Sign(data, "k1", priv1)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("good", func(t *testing.T) {
		id, err := v.Verify(data, sig1)
		if err != nil || id != "k1" {
			t.Fatalf("Verify = %q, %v", id, err)
		}
	})
	t.Run("rotation second key", func(t *testing.T) {
		sig2, _ := Sign(data, "k2", priv2)
		id, err := v.Verify(data, sig2)
		if err != nil || id != "k2" {
			t.Fatalf("Verify = %q, %v", id, err)
		}
		// After rotation k1 is dropped: its signatures stop verifying.
		vNew, _ := NewVerifier([]Key{k2})
		if _, err := vNew.Verify(data, sig1); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("old key after rotation: %v", err)
		}
	})
	t.Run("tampered data", func(t *testing.T) {
		bad := append([]byte{}, data...)
		bad[2] ^= 1
		if _, err := v.Verify(bad, sig1); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("got %v", err)
		}
		if _, err := v.Verify(append(data, ' '), sig1); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("appended byte: got %v", err)
		}
	})
	t.Run("tampered sig", func(t *testing.T) {
		raw := ed25519.Sign(priv1, data)
		raw[10] ^= 0x80
		sf := `{"key_id":"k1","sig":"` + base64.StdEncoding.EncodeToString(raw) + `"}`
		if _, err := v.Verify(data, []byte(sf)); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown key id", func(t *testing.T) {
		sf, _ := Sign(data, "nope", priv1)
		if _, err := v.Verify(data, sf); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		sf, _ := Sign(data, "k1", privOther) // claims k1, signed by another key
		if _, err := v.Verify(data, sf); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("got %v", err)
		}
		sf, _ = Sign(data, "k2", priv1) // valid key, mislabelled id
		if _, err := v.Verify(data, sf); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestMalformedSignatureFile(t *testing.T) {
	k1, priv1 := newKey(t, "k1")
	v, _ := NewVerifier([]Key{k1})
	data := []byte("x")
	good := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, data))
	cases := map[string]string{
		"empty":           ``,
		"not json":        `hello`,
		"array":           `[]`,
		"null":            `null`,
		"unknown field":   `{"key_id":"k1","sig":"` + good + `","extra":1}`,
		"case mismatch":   `{"KEY_ID":"k1","sig":"` + good + `"}`,
		"duplicate field": `{"key_id":"k1","key_id":"k1","sig":"` + good + `"}`,
		"missing sig":     `{"key_id":"k1"}`,
		"missing key_id":  `{"sig":"` + good + `"}`,
		"non-string":      `{"key_id":1,"sig":"` + good + `"}`,
		"bad base64":      `{"key_id":"k1","sig":"!!!"}`,
		"url base64":      `{"key_id":"k1","sig":"` + strings.NewReplacer("+", "-", "/", "_").Replace(good) + "x" + `"}`,
		"short sig":       `{"key_id":"k1","sig":"` + base64.StdEncoding.EncodeToString(make([]byte, 63)) + `"}`,
		"trailing data":   `{"key_id":"k1","sig":"` + good + `"} {}`,
		"truncated":       `{"key_id":"k1","sig":"` + good + `"`,
		"huge":            `{"key_id":"` + strings.Repeat("a", MaxSignatureFileSize) + `","sig":"` + good + `"}`,
	}
	for name, sf := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(data, []byte(sf)); !errors.Is(err, ErrMalformedSignature) {
				t.Fatalf("got %v", err)
			}
		})
	}
	// Sanity: the well-formed variant with whitespace verifies.
	sf := "{\n  \"sig\": \"" + good + "\",\n  \"key_id\": \"k1\"\n}\n"
	if _, err := v.Verify(data, []byte(sf)); err != nil {
		t.Fatalf("well-formed: %v", err)
	}
}

func TestNewVerifierErrors(t *testing.T) {
	k1, _ := newKey(t, "k1")
	if _, err := NewVerifier(nil); err == nil {
		t.Error("empty: want error")
	}
	if _, err := NewVerifier([]Key{k1, k1}); err == nil {
		t.Error("duplicate: want error")
	}
	if _, err := NewVerifier([]Key{{KeyID: "", Public: k1.Public}}); err == nil {
		t.Error("empty id: want error")
	}
	if _, err := NewVerifier([]Key{{KeyID: "x", Public: k1.Public[:31]}}); err == nil {
		t.Error("short key: want error")
	}
}

func TestSignErrors(t *testing.T) {
	_, priv := newKey(t, "k")
	if _, err := Sign(nil, "", priv); err == nil {
		t.Error("empty key id: want error")
	}
	if _, err := Sign(nil, "k", priv[:10]); err == nil {
		t.Error("short key: want error")
	}
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	_, priv := newKey(t, "k")
	for _, id := range []string{"prod-2026", ""} {
		pemData, err := MarshalPrivateKey(priv, id)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(pemData), "BEGIN "+PEMType) {
			t.Fatalf("unexpected PEM: %s", pemData)
		}
		got, gotID, err := ParsePrivateKey(pemData)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(priv) || gotID != id {
			t.Fatalf("round trip mismatch (id %q)", gotID)
		}
	}
	for name, in := range map[string]string{
		"empty":      "",
		"wrong type": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"short":      "-----BEGIN " + PEMType + "-----\nAAAA\n-----END " + PEMType + "-----\n",
	} {
		if _, _, err := ParsePrivateKey([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	pemData, _ := MarshalPrivateKey(priv, "x")
	if _, _, err := ParsePrivateKey(append(pemData, "junk"...)); err == nil {
		t.Error("trailing junk: want error")
	}
}

func TestPrivateKeyFile(t *testing.T) {
	_, priv := newKey(t, "k")
	dir := t.TempDir()
	path := filepath.Join(dir, "signing.key")
	if err := WritePrivateKeyFile(path, priv, "k"); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateKeyFile(path, priv, "k"); err == nil {
		t.Error("overwrite: want error")
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	got, id, err := LoadPrivateKeyFile(path)
	if err != nil || !got.Equal(priv) || id != "k" {
		t.Fatalf("load: %v %q", err, id)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadPrivateKeyFile(path); err == nil || !strings.Contains(err.Error(), "too open") {
			t.Errorf("mode %#o: got %v", mode, err)
		}
	}
	os.Chmod(path, 0o400)
	if _, _, err := LoadPrivateKeyFile(path); err != nil {
		t.Errorf("0400: %v", err)
	}
	if _, _, err := LoadPrivateKeyFile(dir); err == nil {
		t.Error("directory: want error")
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	k, _ := newKey(t, "k")
	s := EncodePublicKey(k.Public)
	got, err := DecodePublicKey(s)
	if err != nil || !got.Equal(k.Public) {
		t.Fatalf("round trip: %v", err)
	}
	key, err := ParseKey("k", s)
	if err != nil || key.KeyID != "k" || !key.Public.Equal(k.Public) {
		t.Fatalf("ParseKey: %v", err)
	}
	for _, bad := range []string{"", "!!", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.RawStdEncoding.EncodeToString(k.Public)} {
		if _, err := DecodePublicKey(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}
