package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// TestSourceContact: a watch that reports "no change" counts as source
// contact for staleness only while the source serves the applied manifest.
func TestSourceContact(t *testing.T) {
	f := newFixture(t)
	if f.agent.SourceContact("x") {
		t.Fatal("contact recorded before anything was applied")
	}
	f.publish(defaultLists, nil)
	f.mustReconcile()
	sum := sha256.Sum256(mustRead(f, "config.json")) // the file source's ETag
	etag := hex.EncodeToString(sum[:])

	f.now = f.now.Add(2 * time.Hour) // past the web policy's max_staleness
	if !f.agent.SourceContact(etag) {
		t.Fatal("contact with the applied manifest's ETag not recorded")
	}
	if s := f.rep.Snapshot(); s.SourceLastSuccess == nil || !s.SourceLastSuccess.Equal(f.now) {
		t.Fatalf("source_last_success = %v, want %v", s.SourceLastSuccess, f.now)
	}
	if f.agent.SourceContact("other") || f.agent.SourceContact("") {
		t.Fatal("contact recorded for a different ETag")
	}

	// A new manifest that is rejected: its ETag is not "what is enforced",
	// so watching it unchanged must not keep the agent fresh.
	f.publish(defaultLists, nil)
	f.writeFile("config.json", append(mustRead(f, "config.json"), ' '))
	if err := f.agent.Reconcile(context.Background()); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	sum = sha256.Sum256(mustRead(f, "config.json"))
	if f.agent.SourceContact(hex.EncodeToString(sum[:])) {
		t.Fatal("contact recorded for a rejected manifest")
	}
}
