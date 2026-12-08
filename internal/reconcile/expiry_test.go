package reconcile

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/ir"
)

func findSet(t *testing.T, rs *ir.Ruleset, name string) ir.Set {
	t.Helper()
	for _, s := range rs.Sets {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no set %q", name)
	return ir.Set{}
}

// forgetfulApplier is fakeApplier plus ForgetState (like nftables.Applier).
type forgetfulApplier struct {
	*fakeApplier
	forgets int
}

func (f *forgetfulApplier) ForgetState() { f.forgets++ }

// List entries with expires= are rendered with their expiry, dropped once it
// passes, and the next reconcile pass re-applies without a new manifest.
func TestExpiringEntries(t *testing.T) {
	f := newFixture(t) // f.now = 2026-12-08T12:00Z
	f.publish(map[string]string{
		"block": "192.0.2.0/24\n" +
			"203.0.113.7 # ticket 1 expires=2026-12-08T13:00Z\n" +
			"203.0.113.9 # expires=2026-12-08T11:00Z\n", // already expired
		"office": defaultLists["office"],
	}, nil)
	f.mustReconcile()
	s := findSet(t, f.app.kernel, "list_block_v4")
	t13 := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	if !slices.Equal(s.Elements, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.7/32")}) ||
		len(s.Expires) != 1 || !s.Expires[netip.MustParsePrefix("203.0.113.7/32")].Equal(t13) {
		t.Fatalf("set %+v", s)
	}

	// Before the expiry: nothing to do, no drift.
	f.now = t13.Add(-time.Minute)
	n := f.app.applies
	f.mustReconcile()
	if f.app.applies != n {
		t.Fatal("re-applied before the expiry")
	}
	if drift, err := f.agent.CheckDrift(context.Background()); err != nil || drift {
		t.Fatalf("drift %v %v", drift, err)
	}

	// The kernel drops the element by its timeout; around the expiry the
	// drift check accepts the table with or without it.
	for _, d := range []time.Duration{-time.Second, time.Second, 30 * time.Second} {
		f.now = t13.Add(d)
		saved := f.app.kernel
		f.app.kernel = ir.Unexpired(saved, t13)
		if drift, err := f.agent.CheckDrift(context.Background()); err != nil || drift {
			t.Fatalf("%v after expiry, kernel without the element: drift %v %v", d, drift, err)
		}
		if d < 2*time.Second {
			f.app.kernel = saved // not garbage-collected yet
			if drift, err := f.agent.CheckDrift(context.Background()); err != nil || drift {
				t.Fatalf("%v after expiry, kernel with the element: drift %v %v", d, drift, err)
			}
		}
		f.app.kernel = saved
	}

	// The next pass after the expiry re-renders and applies, although the
	// manifest did not change.
	f.now = t13.Add(time.Second)
	n = f.app.applies
	f.mustReconcile()
	if f.app.applies != n+1 {
		t.Fatalf("applies %d -> %d, want one more", n, f.app.applies)
	}
	s = findSet(t, f.app.kernel, "list_block_v4")
	if !slices.Equal(s.Elements, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) || s.Expires != nil {
		t.Fatalf("after expiry: set %+v", s)
	}
	// And stays put.
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	if f.app.applies != n+1 {
		t.Fatal("re-applied again")
	}
}

// The drift check compares elements, not only counts, and makes the
// applier forget its remembered state before re-applying.
func TestDriftComparesElements(t *testing.T) {
	f := newFixture(t)
	fa := &forgetfulApplier{fakeApplier: f.app}
	f.agent.d.Applier = fa
	f.publish(defaultLists, nil)
	f.mustReconcile()
	applied := f.app.kernel

	// Same element count, different element.
	k := *applied
	k.Sets = slices.Clone(applied.Sets)
	for i := range k.Sets {
		if k.Sets[i].Name == "list_block_v4" {
			k.Sets[i].Elements = []netip.Prefix{netip.MustParsePrefix("192.0.3.0/24")}
		}
	}
	f.app.kernel = &k
	drift, err := f.agent.CheckDrift(context.Background())
	if err != nil || !drift {
		t.Fatalf("drift %v %v", drift, err)
	}
	if fa.forgets != 1 || f.app.kernel != applied {
		t.Fatalf("forgets %d, kernel restored %v", fa.forgets, f.app.kernel == applied)
	}
}

// A manifest whose allow list holds only already-expired entries is rejected
// as empty (it would lock everyone out of the policy's ports), and the
// previous config keeps being enforced.
func TestAllowListAllExpiredRejected(t *testing.T) {
	f := newFixture(t) // f.now = 2026-12-08T12:00Z
	f.publish(defaultLists, nil)
	f.mustReconcile()
	before := f.app.kernel
	f.publish(map[string]string{
		"block":  defaultLists["block"],
		"office": "198.51.100.7 # expires=2026-12-08T11:00Z\n",
	}, nil)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "empty allow lists") {
		t.Fatalf("err = %v", err)
	}
	if fingerprint(f.app.kernel) != fingerprint(before) {
		t.Fatal("kernel changed")
	}
}
