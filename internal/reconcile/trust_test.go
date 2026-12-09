package reconcile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/state"
)

func policyState(f *fixture, name string) string {
	f.t.Helper()
	for _, p := range f.rep.Snapshot().Policies {
		if p.Name == name {
			return p.State
		}
	}
	f.t.Fatalf("no policy %q in status", name)
	return ""
}

// A source that keeps serving the applied manifest (unchanged, or 304)
// after its expires must not count as source contact: otherwise whoever
// controls the source can freeze the agent on it forever without
// max_staleness ever firing (D23 open item a).
func TestExpiredManifestIsNotSourceContact(t *testing.T) {
	f := newFixture(t) // manifests expire 7 days after f.now
	f.publish(defaultLists, nil)
	f.mustReconcile()
	expires := f.now.Add(7 * 24 * time.Hour)
	sum := sha256.Sum256(mustRead(f, "config.json")) // the file source's ETag
	etag := hex.EncodeToString(sum[:])

	// Shortly before the expiry the unchanged manifest is still contact.
	f.now = expires.Add(-30 * time.Minute)
	f.mustReconcile()
	okAt := f.now
	if s := f.rep.Snapshot(); s.SourceLastSuccess == nil || !s.SourceLastSuccess.Equal(okAt) {
		t.Fatalf("source_last_success = %v, want %v", s.SourceLastSuccess, okAt)
	}

	// After it: unchanged (conditional fetch) is not contact; staleness
	// accumulates from the last real contact and the policy fails closed.
	f.now = expires.Add(2 * time.Hour)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "source serves an expired manifest") {
		t.Fatalf("err = %v, want expired manifest", err)
	}
	s := f.rep.Snapshot()
	if s.SourceLastSuccess == nil || !s.SourceLastSuccess.Equal(okAt) {
		t.Fatalf("source_last_success = %v, want unchanged %v", s.SourceLastSuccess, okAt)
	}
	if !strings.Contains(s.LastError, "expired at "+expires.Format(time.RFC3339)) {
		t.Fatalf("last_error = %q", s.LastError)
	}
	if st := policyState(f, "web"); st != "failed_closed" {
		t.Fatalf("web policy %s, want failed_closed", st)
	}
	// Nor does the watch trigger's "no change".
	if f.agent.SourceContact(etag) {
		t.Fatal("watch contact recorded for an expired manifest")
	}

	// After a restart (ETag forgotten, so the same bytes are fetched
	// again) there was never any contact: staleness counts from the
	// manifest's expires, so the policy still fails closed.
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := policyState(f, "web"); st != "failed_closed" {
		t.Fatalf("after restart: web policy %s, want failed_closed", st)
	}
	if err := f.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "expired manifest") {
		t.Fatalf("after restart: err = %v, want expired manifest", err)
	}
	if s := f.rep.Snapshot(); s.SourceLastSuccess != nil {
		t.Fatalf("after restart: source_last_success = %v, want none", s.SourceLastSuccess)
	}
	if st := policyState(f, "web"); st != "failed_closed" {
		t.Fatalf("after restart: web policy %s, want failed_closed", st)
	}

	// A fresh manifest restores contact and enforcement.
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if s := f.rep.Snapshot(); s.LastError != "" || s.SourceLastSuccess == nil || !s.SourceLastSuccess.Equal(f.now) {
		t.Fatalf("after a new manifest: %+v", s)
	}
	if st := policyState(f, "web"); st != "enforcing" {
		t.Fatalf("after a new manifest: web policy %s", st)
	}
}

// Before an LKG manifest expires, no contact since the restart still means
// no staleness (unchanged behaviour); the fallback only starts at expires.
func TestRestartWithoutContactBeforeExpiry(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.writeFile("config.json", []byte("{}")) // source broken from now on
	f.now = f.now.Add(6 * 24 * time.Hour)
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = f.agent.Reconcile(context.Background())
	if st := policyState(f, "web"); st != "enforcing" {
		t.Fatalf("web policy %s, want enforcing", st)
	}
}

// The manifest and signature are fetched with their own limits, not the
// 256 MiB per-object limit for lists, since nothing has verified them yet
// (D23 open item b).
func TestManifestAndSignatureFetchLimits(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	good, goodSig := mustRead(f, "config.json"), mustRead(f, "config.json.sig")

	f.writeFile("config.json", bytes.Repeat([]byte(" "), config.MaxManifestSize+1))
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("over the %d byte limit", config.MaxManifestSize)) {
		t.Fatalf("oversized manifest: err = %v", err)
	}

	f.writeFile("config.json", good)
	f.writeFile("config.json.sig", append(bytes.Repeat([]byte(" "), sign.MaxSignatureFileSize), goodSig...))
	err = f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "fetch config.json.sig") ||
		!strings.Contains(err.Error(), fmt.Sprintf("over the %d byte limit", sign.MaxSignatureFileSize)) {
		t.Fatalf("oversized signature: err = %v", err)
	}
	if f.rep.Snapshot().Configured {
		t.Fatal("applied despite oversized objects")
	}

	f.writeFile("config.json.sig", goodSig)
	f.mustReconcile()
}

// A version number names one manifest: the applied version offered again
// with different bytes is refused (D23 open item c); the same bytes are
// still a re-apply, and a local force overrides.
func TestSameVersionDifferentContent(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil) // v1
	f.mustReconcile()
	v1, v1Sig := mustRead(f, "config.json"), mustRead(f, "config.json.sig")
	sha1 := f.rep.Snapshot().ManifestSHA256

	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.0/24\n", "office": defaultLists["office"]},
		func(m map[string]any) { m["version"] = 1 })
	err := f.agent.Reconcile(context.Background())
	if !errors.Is(err, state.ErrVersionReused) || !strings.Contains(err.Error(), "publish with a higher version") {
		t.Fatalf("err = %v, want ErrVersionReused", err)
	}
	if s := f.rep.Snapshot(); s.ConfigVersion != 1 || s.ManifestSHA256 != sha1 {
		t.Fatalf("status changed: version %d sha %s", s.ConfigVersion, s.ManifestSHA256)
	}
	if got := setElems(f.app.kernel, "list_block_v4"); got != 1 {
		t.Fatalf("list_block_v4 = %d elements, want the v1 content", got)
	}

	// The original bytes again, to an agent that has nothing in memory
	// (restart without LKG): verified anew, and accepted as a re-apply.
	f.writeFile("config.json", v1)
	f.writeFile("config.json.sig", v1Sig)
	f.newAgent()
	f.mustReconcile()
	// And with LKG restored, then a drift re-apply: no version check.
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mustReconcile()
	f.app.kernel = nil
	if drift, err := f.agent.CheckDrift(context.Background()); err != nil || !drift {
		t.Fatalf("drift %v %v", drift, err)
	}

	// A local force accepts the reused version.
	f.version = 0
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.0/24\n", "office": defaultLists["office"]}, nil)
	f.cfg.ForceVersion = true
	f.mustReconcile()
	if got := setElems(f.app.kernel, "list_block_v4"); got != 2 {
		t.Fatalf("forced: list_block_v4 = %d elements, want 2", got)
	}
	if last, _, _ := f.store.LastApplied(); last.Version != 1 || last.ManifestSHA256 == sha1 {
		t.Fatalf("forced: state %+v", last)
	}
}
