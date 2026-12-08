package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/sign"
)

// ObjectKind selects upload headers (cache policy, content type).
type ObjectKind int

const (
	// KindList is an immutable, content-addressed list file.
	KindList ObjectKind = iota
	// KindSignature is config.json.sig.
	KindSignature
	// KindManifest is config.json.
	KindManifest
)

func (k ObjectKind) String() string {
	return [...]string{"list", "signature", "manifest"}[k]
}

// CacheControl is the Cache-Control header used for each kind: lists never
// change under their name; the manifest and signature must be revalidated.
func (k ObjectKind) CacheControl() string {
	if k == KindList {
		return "public, max-age=31536000, immutable"
	}
	return "no-cache"
}

// ContentType is the Content-Type header used for each kind.
func (k ObjectKind) ContentType() string {
	if k == KindList {
		return "text/plain; charset=utf-8"
	}
	return "application/json"
}

// Uploader writes objects under a base location. Paths are relative,
// slash-separated ("lists/x.<sha>.txt", "config.json").
type Uploader interface {
	// Location describes the base location for messages.
	Location() string
	// Same reports whether the object at path already exists with exactly
	// data (false when unsure).
	Same(ctx context.Context, path string, data []byte) (bool, error)
	// Put writes data at path. A reader must never see a partial object.
	Put(ctx context.Context, path string, data []byte, kind ObjectKind) error
}

// LocalRelease is a release directory that passed VerifyLocalRelease.
type LocalRelease struct {
	Dir       string
	Manifest  *config.Manifest
	Raw       []byte
	Signature []byte
	// KeyID is the signature's key_id; Verified tells whether it was checked
	// against trusted keys.
	KeyID    string
	Verified bool
	// Lists are the referenced list files, sorted by name.
	Lists []LocalList
}

// LocalList is one referenced list file of a release directory.
type LocalList struct {
	Name   string
	Ref    string
	Source string
	Data   []byte
}

// VerifyOptions tunes VerifyLocalRelease.
type VerifyOptions struct {
	// Keys, if non-empty, are the trusted public keys: the signature must
	// verify against one of them.
	Keys []sign.Key
	// Environment, if set, must equal the manifest's environment.
	Environment string
	// Now rejects an expired manifest. Zero means time.Now().
	Now time.Time
}

// VerifyLocalRelease checks a release directory before publishing:
// config.json is a valid manifest (strict, plain JSON, semantically valid,
// not expired), config.json.sig is present and well-formed (and verifies
// when keys are given), and every referenced list exists at its ref with
// the manifest's sha256 and parses.
func VerifyLocalRelease(dir string, o VerifyOptions) (*LocalRelease, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	m, err := config.ParseManifest(raw)
	if err != nil {
		return nil, prefixErr(filepath.Join(dir, ManifestName), err)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	if _, err := config.ValidateManifest(m, config.ValidateOptions{Environment: o.Environment, Now: now, AllowFailOpen: true}); err != nil {
		return nil, prefixErr(filepath.Join(dir, ManifestName), err)
	}
	sigPath := filepath.Join(dir, SignatureName)
	sigData, err := os.ReadFile(sigPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s missing: sign the release first (nfsync build --sign-key, or nfsync sign)", sigPath)
	}
	if err != nil {
		return nil, err
	}
	s, err := sign.ParseSignature(sigData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sigPath, err)
	}
	r := &LocalRelease{Dir: dir, Manifest: m, Raw: raw, Signature: sigData, KeyID: s.KeyID}
	if len(o.Keys) > 0 {
		v, err := sign.NewVerifier(o.Keys)
		if err != nil {
			return nil, err
		}
		if _, err := v.Verify(raw, sigData); err != nil {
			return nil, fmt.Errorf("%s: %w", sigPath, err)
		}
		r.Verified = true
	}
	if m.Filter != nil {
		for _, name := range sortedKeys(m.Filter.Lists) {
			ref := m.Filter.Lists[name]
			p := filepath.Join(dir, filepath.FromSlash(ref.Ref))
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("list %q: %w", name, err)
			}
			if got := lists.SHA256Hex(data); got != ref.SHA256 {
				return nil, fmt.Errorf("list %q: %s has sha256 %s, the manifest says %s", name, p, got, ref.SHA256)
			}
			if _, _, err := lists.ParseWithOptions(ref.Ref, bytes.NewReader(data), lists.ParseOptions{Strict: true}); err != nil {
				return nil, fmt.Errorf("list %q: %w", name, err)
			}
			r.Lists = append(r.Lists, LocalList{Name: name, Ref: ref.Ref, Source: ref.Source, Data: data})
		}
	}
	return r, nil
}

// PublishOptions tunes Publish.
type PublishOptions struct {
	// ListUploader returns the uploader for a list with a source override.
	// When nil, lists with an override are skipped (they must be published
	// to their own location separately).
	ListUploader func(ctx context.Context, source string) (Uploader, error)
	// DryRun only prints the plan (it still checks which objects exist).
	DryRun bool
	// Log receives one line per object. Nil discards.
	Log io.Writer
}

// PublishStep is one object of a publish plan.
type PublishStep struct {
	Location string
	Path     string
	Kind     ObjectKind
	// Skipped is true when the object already existed with the same bytes.
	Skipped bool
}

// Publish uploads r to dest in the safe order of spec 4.4: every list
// first, then config.json.sig, then config.json (both in one atomic write
// when dest is a PairUploader). Objects that already exist
// with the same content are skipped. It returns the steps taken (or
// planned, with DryRun).
func Publish(ctx context.Context, r *LocalRelease, dest Uploader, o PublishOptions) ([]PublishStep, error) {
	logw := o.Log
	if logw == nil {
		logw = io.Discard
	}
	var steps []PublishStep
	// check records and logs the step; it reports whether to upload.
	check := func(u Uploader, path string, data []byte, kind ObjectKind) (bool, error) {
		same, err := u.Same(ctx, path, data)
		if err != nil {
			return false, fmt.Errorf("%s: check %s: %w", u.Location(), path, err)
		}
		st := PublishStep{Location: u.Location(), Path: path, Kind: kind, Skipped: same}
		steps = append(steps, st)
		verb := "upload"
		switch {
		case same:
			verb = "unchanged"
		case o.DryRun:
			verb = "would upload"
		}
		fmt.Fprintf(logw, "%-12s %s%s (%s, %d bytes)\n", verb, u.Location(), path, kind, len(data))
		return !same && !o.DryRun, nil
	}
	put := func(u Uploader, path string, data []byte, kind ObjectKind) error {
		if up, err := check(u, path, data, kind); err != nil || !up {
			return err
		}
		if err := u.Put(ctx, path, data, kind); err != nil {
			return fmt.Errorf("%s: upload %s: %w", u.Location(), path, err)
		}
		return nil
	}

	for _, l := range r.Lists {
		u := dest
		if l.Source != "" {
			if o.ListUploader == nil {
				fmt.Fprintf(logw, "%-12s %s (list %q has source %s; publish it there separately)\n", "skip", l.Ref, l.Name, l.Source)
				continue
			}
			var err error
			if u, err = o.ListUploader(ctx, l.Source); err != nil {
				return steps, fmt.Errorf("list %q: source %s: %w", l.Name, l.Source, err)
			}
		}
		if err := put(u, l.Ref, l.Data, KindList); err != nil {
			return steps, err
		}
	}
	if pu, ok := dest.(PairUploader); ok {
		// Signature and manifest in one atomic write (Consul transaction).
		upSig, err := check(dest, SignatureName, r.Signature, KindSignature)
		if err != nil {
			return steps, err
		}
		upMan, err := check(dest, ManifestName, r.Raw, KindManifest)
		if err != nil {
			return steps, err
		}
		if upSig || upMan {
			if err := pu.PutPair(ctx, SignatureName, r.Signature, ManifestName, r.Raw); err != nil {
				return steps, fmt.Errorf("%s: upload %s and %s: %w", dest.Location(), SignatureName, ManifestName, err)
			}
		}
		return steps, nil
	}
	if err := put(dest, SignatureName, r.Signature, KindSignature); err != nil {
		return steps, err
	}
	if err := put(dest, ManifestName, r.Raw, KindManifest); err != nil {
		return steps, err
	}
	return steps, nil
}
