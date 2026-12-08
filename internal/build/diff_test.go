package build

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

func mustPrefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// release builds an in-memory Release from policies and list contents.
func release(t *testing.T, loc string, version uint64, env string, pols []config.Policy, ls map[string][]string, sources map[string]string) *Release {
	t.Helper()
	r := &Release{Location: loc, Lists: map[string]lists.List{}, Manifest: &config.Manifest{
		SchemaVersion: 1, Version: version, Environment: env,
		Expires: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).Add(time.Duration(version) * time.Hour),
		Filter:  &config.Filter{Policies: pols, Lists: map[string]config.ListRef{}},
	}}
	for name, ps := range ls {
		l := lists.Normalize(mustPrefixes(t, ps...))
		sum := lists.SHA256Hex(lists.Format(l))
		r.Lists[name] = l
		r.Manifest.Filter.Lists[name] = config.ListRef{Ref: "lists/" + name + "." + sum + ".txt", SHA256: sum, Source: sources[name]}
	}
	return r
}

func diffFixture(t *testing.T) (*Release, *Release) {
	tcp := func(ports ...uint16) config.Ports {
		var p config.Ports
		for _, x := range ports {
			p.TCP = append(p.TCP, config.PortRange{From: x, To: x})
		}
		return p
	}
	many := []string{}
	for i := range 60 {
		many = append(many, fmt.Sprintf("198.18.%d.0/24", 2*i))
	}
	oldR := release(t, "s3://acme/prod/", 100, "prod", []config.Policy{
		{Name: "public-web", Ports: tcp(80, 443), Mode: config.PolicyDenyListed, Deny: []string{"abuse"}},
		{Name: "admin", Ports: tcp(8443), Mode: config.PolicyAllowListed, Allow: []string{"office-vpn"}},
		{Name: "legacy", Ports: tcp(2222), Mode: config.PolicyDenyListed, Deny: []string{"abuse"}},
	}, map[string][]string{
		"abuse":      {"192.0.2.0/24", "10.0.0.0/8"},
		"office-vpn": {"203.0.113.0/24", "2001:db8::/32"},
		"old-feed":   {"100.64.0.0/10"},
		"same":       {"172.16.0.0/12"},
	}, nil)
	newR := release(t, "release/", 101, "prod", []config.Policy{
		{Name: "public-web", Ports: tcp(80, 443), Mode: config.PolicyDenyListed, Deny: []string{"abuse", "spamhaus"},
			OnFailure: config.FailClosed},
		{Name: "admin", Ports: tcp(8443, 8444), Mode: config.PolicyAllowListed, Allow: []string{"office-vpn"},
			OnFailure: config.FailOpen, MaxStaleness: &config.Duration{Duration: 24 * time.Hour}},
		{Name: "ssh", Ports: tcp(22), Mode: config.PolicyAllowListed, Allow: []string{"office-vpn"}},
	}, map[string][]string{
		"abuse":      {"192.0.2.0/24", "10.0.0.0/8", "203.0.113.66/32", "2001:db8:bad::/48"},
		"office-vpn": {"203.0.113.0/25", "2001:db8::/32"},
		"spamhaus":   many,
		"same":       {"172.16.0.0/12"},
	}, map[string]string{"spamhaus": "s3://shared-feeds/nfsync/"})
	return oldR, newR
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, got) {
		t.Errorf("%s differs (run with -update):\n%s", path, got)
	}
}

func TestDiffGolden(t *testing.T) {
	oldR, newR := diffFixture(t)
	d := Diff(oldR, newR)
	if !d.HasChanges() {
		t.Fatal("no changes")
	}
	var b bytes.Buffer
	if err := d.WriteText(&b, 50); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "diff.txt", b.Bytes())
	b.Reset()
	if err := d.WriteMarkdown(&b, 50); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "diff.md", b.Bytes())
	b.Reset()
	if err := d.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	var back DiffResult
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Lists) != 4 || len(back.Policies) != 4 || len(back.Lists[3].Added) != 60 {
		t.Fatalf("json: %d lists, %d policies", len(back.Lists), len(back.Policies))
	}
}

func TestDiffStatuses(t *testing.T) {
	oldR, newR := diffFixture(t)
	d := Diff(oldR, newR)
	got := map[string]string{}
	for _, l := range d.Lists {
		got["list "+l.Name] = l.Status
	}
	for _, p := range d.Policies {
		var fields []string
		for _, c := range p.Changes {
			fields = append(fields, c.Field)
		}
		got["policy "+p.Name] = p.Status + " " + strings.Join(fields, ",")
	}
	want := map[string]string{
		"list abuse":        StatusChanged,
		"list office-vpn":   StatusChanged,
		"list old-feed":     StatusRemoved,
		"list spamhaus":     StatusAdded,
		"policy admin":      "changed ports,on_failure,max_staleness",
		"policy legacy":     "removed ports,mode,deny,on_failure",
		"policy public-web": "changed deny",
		"policy ssh":        "added ports,mode,allow,on_failure",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

func TestDiffNoChanges(t *testing.T) {
	oldR, _ := diffFixture(t)
	same := *oldR
	m := *oldR.Manifest
	m.Version++
	same.Manifest = &m
	d := Diff(oldR, &same)
	if d.HasChanges() {
		t.Fatalf("changes: %+v", d)
	}
	var b bytes.Buffer
	d.WriteText(&b, 0)
	if !strings.Contains(b.String(), "No changes to policies or lists.") || !strings.Contains(b.String(), "version:     100 -> 101") {
		t.Fatal(b.String())
	}
}

func TestDiffAgainstNothing(t *testing.T) {
	_, newR := diffFixture(t)
	d := Diff(nil, newR)
	if !d.HasChanges() || len(d.Policies) != 3 || len(d.Lists) != 4 {
		t.Fatalf("%+v", d)
	}
	var b bytes.Buffer
	d.WriteMarkdown(&b, 2)
	if !strings.Contains(b.String(), "| Version | (none) | 101 |") || !strings.Contains(b.String(), "+ ... and 58 more") {
		t.Fatal(b.String())
	}
}
