package ir

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestUnexpired(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	p := netip.MustParsePrefix
	rs := &Ruleset{Table: "t", Sets: []Set{
		{Name: "perm", Family: IPv4, Elements: []netip.Prefix{p("10.0.0.0/8")}},
		{Name: "exp", Family: IPv4, Elements: []netip.Prefix{p("10.0.0.0/8"), p("11.0.0.0/8"), p("12.0.0.0/8")},
			Expires: map[netip.Prefix]time.Time{p("11.0.0.0/8"): t0, p("12.0.0.0/8"): t0.Add(time.Hour)}},
	}}
	if got := Unexpired(rs, t0.Add(-time.Second)); got != rs {
		t.Fatal("nothing expired: want rs itself")
	}
	got := Unexpired(rs, t0) // expiry == now counts as expired
	if !reflect.DeepEqual(got.Sets[1].Elements, []netip.Prefix{p("10.0.0.0/8"), p("12.0.0.0/8")}) ||
		len(got.Sets[1].Expires) != 1 || len(rs.Sets[1].Elements) != 3 {
		t.Fatalf("got %+v (input %+v)", got.Sets[1], rs.Sets[1])
	}
	got = Unexpired(rs, t0.Add(time.Hour))
	if s := got.Sets[1]; s.HasTimeouts() || s.Expires != nil || len(s.Elements) != 1 {
		t.Fatalf("all expired: %+v", s)
	}
	if got := Unexpired(&Ruleset{}, t0); got == nil {
		t.Fatal("nil")
	}
}
