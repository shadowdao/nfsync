package nftables

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A full replace over an existing table never deletes the table or a base
// chain whose hook is unchanged (re-registering the hook let packets through
// on some kernels); it flushes every chain before deleting sets and regular
// chains, and the result equals a fresh apply.
func TestFullReplaceKeepsBaseChain(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial, DisableElementSync: true})
	rs := sampleRuleset()
	ctx := context.Background()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	k.calls = nil
	rs2 := sampleRuleset()
	rs2.Sets[2].Elements = pfx("198.51.100.0/24")
	rs2.Chains[1].Rules = rs2.Chains[1].Rules[:len(rs2.Chains[1].Rules)-1] // structural change
	if err := a.Apply(ctx, rs2); err != nil {
		t.Fatal(err)
	}
	c := k.calls
	if slices.Contains(c, "delete table 1 nfsync") || slices.Contains(c, "delete chain nfsync prerouting") {
		t.Fatalf("table or base chain deleted: %q", c)
	}
	lastFlush := -1
	for i, call := range c {
		if len(call) > 12 && call[:12] == "flush chain " {
			lastFlush = i
		}
	}
	for i, call := range c {
		if (len(call) > 11 && call[:11] == "delete set ") || (len(call) > 13 && call[:13] == "delete chain ") {
			if i < lastFlush {
				t.Fatalf("%q before all chains were flushed: %q", call, c)
			}
		}
	}
	got, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(got) != Fingerprint(rs2) {
		t.Fatalf("kernel after replace differs from desired")
	}

	// A changed base chain hook (priority here) is deleted and re-created.
	k.calls = nil
	rs3 := sampleRuleset()
	for i := range rs3.Chains {
		if rs3.Chains[i].Hook != "" {
			rs3.Chains[i].Priority--
		}
	}
	if err := a.Apply(ctx, rs3); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.calls, "delete chain nfsync prerouting") {
		t.Fatalf("base chain with a new priority not replaced: %q", k.calls)
	}
}

// When the table's contents cannot be listed, the full replace fails and
// the kernel keeps the previous ruleset (the agent retries).
func TestFullReplaceReadErrorKeepsKernel(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	rs := sampleRuleset()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	a.ForgetState()
	k.failList = errors.New("EPERM")
	rs2 := sampleRuleset()
	rs2.Sets[2].Elements = pfx("198.51.100.0/24")
	if err := a.Apply(ctx, rs2); err == nil {
		t.Fatal("apply succeeded without being able to list the table")
	}
	k.failList = nil
	got, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(got) != Fingerprint(rs) {
		t.Fatal("kernel changed")
	}
}
