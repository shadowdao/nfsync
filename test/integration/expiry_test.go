//go:build integration

package integration_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
)

var (
	timeoutRE = regexp.MustCompile(` (timeout|expires) [0-9dhms]+`)
	wrapRE    = regexp.MustCompile(`,\s*\n\s*`)
)

// writeTemp writes content to a file in a test temp dir and returns its path.
func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.nft")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// withExpiry sets expiries on elements of the named set.
func withExpiry(rs *ir.Ruleset, set string, exp map[netip.Prefix]time.Time) *ir.Ruleset {
	for i := range rs.Sets {
		if rs.Sets[i].Name == set {
			rs.Sets[i].Expires = exp
		}
	}
	return rs
}

// A deny-list element with a short per-element timeout disappears from the
// kernel set by itself, traffic from it is then allowed, and re-applying
// the same ruleset (as the agent does on its next pass) does not bring it
// back.
func TestElementTimeoutExpiresInKernel(t *testing.T) {
	tp := newTopology(t)
	tp.listen(t, policyPort)
	a := tp.applier(t, nftables.Options{TextRenderer: render.Text})
	ctx := context.Background()
	start := time.Now()
	short, long := host(clientB), netip.MustParsePrefix("203.0.113.0/24")
	rs := withExpiry(buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "web", port: policyPort, deny: []netip.Prefix{short, long}}),
		"list_web_deny_v4", map[netip.Prefix]time.Time{short: start.Add(3 * time.Second), long: start.Add(time.Hour)})
	mustApply(t, a, rs) // includes nft -c of render.Text with `flags interval,timeout`
	expectMode(t, a, nftables.ModeFull)
	listed := nftCLI(t, tp.server, "list", "set", "inet", "nfsync", "list_web_deny_v4")
	t.Logf("set after apply:\n%s", listed)
	// The timeout is relative to start: "2s9xxms" unless the apply itself
	// was slow (~240 ms seen on EL8/arm64), so only the whole seconds are
	// checked.
	if !strings.Contains(listed, "flags interval,timeout") || !strings.Contains(listed, clientB.String()+" timeout 2s") {
		t.Fatal("set has no element timeouts")
	}
	expectReach(t, tp, clientB, serverV4, policyPort, false)
	expectReach(t, tp, clientA, serverV4, policyPort, true)

	// Wait for the kernel to expire the element (GC runs about once a
	// second on older kernels).
	deadline := start.Add(3*time.Second + 2500*time.Millisecond)
	for strings.Contains(nftCLI(t, tp.server, "list", "set", "inet", "nfsync", "list_web_deny_v4"), clientB.String()) {
		if time.Now().After(deadline) {
			t.Fatal("element still in the set 2.5s after its timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("element gone %v after the apply", time.Since(start).Round(10*time.Millisecond))
	expectReach(t, tp, clientB, serverV4, policyPort, true)

	// The kernel can drop the element a few ms (one jiffy) before its
	// wall-clock expiry; until that passes, the next pass still sees it as
	// unexpired and is a no-op (harmless: the kernel already enforces the
	// expiry). Wait for it, so the pass below drops it from the ruleset.
	if d := time.Until(start.Add(3 * time.Second)); d > 0 {
		time.Sleep(d + 50*time.Millisecond)
	}

	// The agent's next pass applies the same input: the expired element is
	// dropped (not re-added), only the marker changes.
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st := expectMode(t, a, nftables.ModeElements)
	if st.SetsChanged != 0 {
		t.Fatalf("stats %+v", st)
	}
	expectInEffect(t, a, ir.Unexpired(rs, time.Now()))
	expectReach(t, tp, clientB, serverV4, policyPort, true)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	expectMode(t, a, nftables.ModeNoop)
	// A fresh applier (kernel planning, expiries compared with a
	// tolerance) agrees.
	b := tp.applier(t, nftables.Options{})
	if err := b.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := expectMode(t, b, nftables.ModeNoop); st.Planned != nftables.PlannedKernel {
		t.Fatalf("fresh applier: %+v", st)
	}
}

// Applying the same ruleset with element timeouts twice writes nothing the
// second time, whether planned from memory or from the kernel, and the
// netlink-applied set lists like the text emitter's (apart from the time
// left).
func TestElementTimeoutNoChurn(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	now := time.Now()
	deny := pfx("198.51.100.0/24", "203.0.113.0/24", "203.0.114.7", "2001:db8:bad::/48")
	exp := map[netip.Prefix]time.Time{deny[1]: now.Add(time.Hour), deny[2]: now.Add(26*time.Hour + 3*time.Minute), deny[3]: now.Add(90 * time.Minute)}
	rs := buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "web", port: policyPort, deny: deny})
	for i := range rs.Sets {
		for p, t := range exp {
			if rs.Sets[i].Name == "list_web_deny_v4" && p.Addr().Is4() || rs.Sets[i].Name == "list_web_deny_v6" && p.Addr().Is6() {
				if rs.Sets[i].Expires == nil {
					rs.Sets[i].Expires = map[netip.Prefix]time.Time{}
				}
				rs.Sets[i].Expires[p] = t
			}
		}
	}
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, TextRenderer: render.Text})
	mustApply(t, a, rs)
	expectInEffect(t, a, rs)
	for i := range 3 {
		time.Sleep(300 * time.Millisecond)
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if st := expectMode(t, a, nftables.ModeNoop); st.Planned != nftables.PlannedMemory {
			t.Fatalf("round %d: %+v", i, st)
		}
		a.ForgetState()
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if st := expectMode(t, a, nftables.ModeNoop); st.Planned != nftables.PlannedKernel {
			t.Fatalf("round %d (kernel): %+v", i, st)
		}
	}

	// Text parity: load the text emitter's output into a second namespace
	// and compare the listings without the "expires ..." part.
	netlinkOut := nftCLI(t, ns, "list", "table", "inet", "nfsync")
	ns2 := nsOnly(t)
	nftCLI(t, ns2, "-f", writeTemp(t, render.Text(rs)))
	textOut := nftCLI(t, ns2, "list", "table", "inet", "nfsync")
	// The timeouts differ: netlink writes the exact time left (ms), the
	// text whole seconds; element line wrapping follows the text width.
	clean := func(s string) string {
		s = timeoutRE.ReplaceAllString(stripCounters(s), "")
		s = wrapRE.ReplaceAllString(s, ", ")
		// The text form has no marker chain.
		if i := strings.Index(s, "\tchain "+nftables.MetaChain); i >= 0 {
			if j := strings.Index(s[i:], "\t}\n"); j >= 0 {
				s = s[:i] + s[i+j+3:]
			}
		}
		return canonBlocks(s)
	}
	if clean(netlinkOut) != clean(textOut) {
		t.Fatalf("listings differ:\n--- netlink ---\n%s\n--- text ---\n%s", netlinkOut, textOut)
	}
	if !regexp.MustCompile(`203\.0\.114\.7 timeout 1d2h(2m59s\d+ms|3m) expires `).MatchString(netlinkOut) {
		t.Fatalf("listing:\n%s", netlinkOut)
	}
}
