package build

import (
	"strings"
	"testing"
)

// Entries already expired at build time are warned about and left out of
// the release; others keep their expiry in the published list.
func TestBuildExpiringEntries(t *testing.T) {
	files := defaultFiles()
	files["feeds/abuse.txt"] = "192.0.2.0/24\n" +
		"203.0.113.7  # ticket 42 expires=2026-12-09T00:00Z\n" +
		"198.18.0.1   # expires=2026-12-08T11:59:59Z\n"
	res := mustBuild(t, writeProject(t, testProject, files), Options{})
	var data string
	for _, l := range res.Lists {
		if l.Name == "abuse" {
			data = string(l.Data)
		}
	}
	if want := "192.0.2.0/24\n203.0.113.7/32 # expires=2026-12-09T00:00:00Z\n"; data != want {
		t.Fatalf("published list:\n%s", data)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "1 entry expired before 2026-12-08T12:00:00Z: 198.18.0.1/32 (expired 2026-12-08T11:59:59Z); left out of the release") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %q", res.Warnings)
	}
}

// An allow_listed policy whose allow lists hold only expiring entries gets a
// warning (it will lock out everyone once they expire); one permanent entry
// is enough to silence it.
func TestBuildWarnsAllowListAllExpiring(t *testing.T) {
	files := defaultFiles()
	files["lists/office-vpn.txt"] = "203.0.113.7  # expires=2026-12-09T00:00Z\n198.51.100.7  # expires=2026-12-10T00:00Z\n"
	res := mustBuild(t, writeProject(t, testProject, files), Options{})
	if !hasWarning(res.Warnings, `policy "admin": every entry of its allow lists expires; after 2026-12-10T00:00:00Z`) {
		t.Fatalf("warnings %q", res.Warnings)
	}
	files["lists/office-vpn.txt"] += "2001:db8::/32\n"
	res = mustBuild(t, writeProject(t, testProject, files), Options{})
	if hasWarning(res.Warnings, "every entry of its allow lists expires") {
		t.Fatalf("warned with a permanent entry: %q", res.Warnings)
	}
}
