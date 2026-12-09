package ipset

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/lists"
)

var t0 = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

// mk builds a List from "prefix" or "prefix@sec" strings without
// normalizing, so Build sees overlaps and duplicates as given.
func mk(specs ...string) lists.List {
	var l lists.List
	for _, s := range specs {
		var exp time.Time
		for i := range len(s) {
			if s[i] == '@' {
				sec := 0
				for _, c := range s[i+1:] {
					sec = sec*10 + int(c-'0')
				}
				exp = at(sec)
				s = s[:i]
				break
			}
		}
		p := pfx(s)
		if p.Addr().Is4() {
			l.V4 = append(l.V4, p)
		} else {
			l.V6 = append(l.V6, p)
		}
		if !exp.IsZero() {
			if l.Expires == nil {
				l.Expires = map[netip.Prefix]time.Time{}
			}
			l.Expires[p] = exp
		}
	}
	return l
}

func check(t *testing.T, s *Set, now time.Time, addr string, want bool) {
	t.Helper()
	if got := s.Contains(ip(addr), now); got != want {
		t.Errorf("Contains(%s, %s) = %v, want %v", addr, now.Format(time.RFC3339Nano), got, want)
	}
}

func TestBoundaries(t *testing.T) {
	s := Build(mk("10.0.0.0/24", "192.0.2.7/32", "2001:db8::/32", "2001:db8:1::1/128"))
	for _, c := range []struct {
		a    string
		want bool
	}{
		{"9.255.255.255", false}, {"10.0.0.0", true}, {"10.0.0.255", true}, {"10.0.1.0", false},
		{"192.0.2.6", false}, {"192.0.2.7", true}, {"192.0.2.8", false},
		{"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", false}, {"2001:db8::", true},
		{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true}, {"2001:db9::", false},
		{"2001:db8:1::1", true},
		{"::ffff:10.0.0.5", true}, {"::ffff:10.0.1.5", false}, // IPv4-mapped
		{"::a00:5", false}, // IPv4-compatible is not mapped
	} {
		check(t, s, t0, c.a, c.want)
	}
	if s.Contains(netip.Addr{}, t0) {
		t.Error("zero Addr matched")
	}
	check(t, s, t0, "fe80::1%eth0", false)
	if !s.Contains(ip("2001:db8::1%eth0"), t0) {
		t.Error("zone should be ignored")
	}
	if got := s.LenV4() + s.LenV6(); got != s.Len() || s.Len() != 3 {
		t.Errorf("Len = %d (v4 %d, v6 %d), want 3", s.Len(), s.LenV4(), s.LenV6())
	}
}

func TestWholeSpace(t *testing.T) {
	s := Build(mk("0.0.0.0/0", "::/0"))
	for _, a := range []string{"0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:1.2.3.4"} {
		check(t, s, t0, a, true)
	}
	// Last address entries, nested in /0, with expiries.
	s = Build(mk("0.0.0.0/0@10", "255.255.255.255/32", "::/0@10", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128@20"))
	check(t, s, at(10), "255.255.255.255", true)
	check(t, s, at(10), "255.255.255.254", false)
	check(t, s, at(15), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)
	check(t, s, at(15), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", false)
	check(t, s, at(20), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)
	if s.LenV4() != 2 || s.LenV6() != 2 {
		t.Errorf("intervals v4 %d v6 %d, want 2 2", s.LenV4(), s.LenV6())
	}
}

func TestMerge(t *testing.T) {
	// Adjacent and overlapping prefixes from several lists merge into one
	// interval when their expiries agree.
	s := Build(mk("10.0.0.0/25", "10.0.1.0/24"), mk("10.0.0.128/25", "10.0.0.64/26"), mk("2001:db8::/33", "2001:db8:8000::/33"))
	if s.LenV4() != 1 || s.LenV6() != 1 {
		t.Fatalf("intervals v4 %d v6 %d, want 1 1", s.LenV4(), s.LenV6())
	}
	check(t, s, t0, "10.0.1.255", true)
	check(t, s, t0, "10.0.2.0", false)
	// Different expiries keep separate intervals.
	s = Build(mk("10.0.0.0/25@5", "10.0.0.128/25@6"))
	if s.LenV4() != 2 {
		t.Errorf("intervals %d, want 2", s.LenV4())
	}
}

func TestOverlappingExpiries(t *testing.T) {
	s := Build(
		mk("10.0.0.0/16@100", "10.0.5.0/24@50", "10.0.6.0/24@200", "10.0.7.0/24"),
		mk("10.0.6.0/24@150", "10.0.6.128/25@300", "10.0.5.0/24@80"),
	)
	cases := []struct {
		addr string
		sec  int
		want bool
	}{
		{"10.0.1.1", 99, true}, {"10.0.1.1", 100, false},
		{"10.0.5.1", 99, true}, {"10.0.5.1", 100, false}, // inner shorter-lived: container wins
		{"10.0.6.1", 199, true}, {"10.0.6.1", 200, false}, // max of 100, 200, 150
		{"10.0.6.129", 299, true}, {"10.0.6.129", 300, false},
		{"10.0.7.1", 1 << 30, true}, // permanent beats any expiry
		{"10.0.8.0", 100, false},
	}
	for _, c := range cases {
		check(t, s, at(c.sec), c.addr, c.want)
	}
	for _, c := range []struct{ now, next int }{{0, 100}, {99, 100}, {100, 200}, {250, 300}} {
		if got, ok := s.NextExpiry(at(c.now)); !ok || !got.Equal(at(c.next)) {
			t.Errorf("NextExpiry(%d) = %v, %v; want %d", c.now, got, ok, c.next)
		}
	}
	// 50, 80 and 150 are dominated everywhere: no result changes then.
	if len(s.times) != 3 {
		t.Errorf("times %v, want only 100, 200, 300", s.times)
	}
	if _, ok := s.NextExpiry(at(300)); ok {
		t.Error("NextExpiry after last expiry reported one")
	}
}

func TestExpiryBoundary(t *testing.T) {
	// Same boundary as lists.List.Unexpired and ir.Unexpired: an entry
	// expiring at T matches strictly before T only.
	l := mk("192.0.2.1/32@10", "2001:db8::1/128@10")
	s := Build(l)
	T := at(10)
	for _, c := range []struct {
		now  time.Time
		want bool
	}{{T.Add(-time.Nanosecond), true}, {T, false}, {T.Add(time.Nanosecond), false}} {
		check(t, s, c.now, "192.0.2.1", c.want)
		check(t, s, c.now, "2001:db8::1", c.want)
		check(t, s, c.now, "::ffff:192.0.2.1", c.want)
		u := l.Unexpired(c.now)
		if (len(u.V4) == 1) != c.want || (len(u.V6) == 1) != c.want {
			t.Errorf("lists.Unexpired disagrees at %v", c.now)
		}
	}
	if got, ok := s.NextExpiry(T.Add(-time.Nanosecond)); !ok || !got.Equal(T) {
		t.Errorf("NextExpiry just before = %v %v", got, ok)
	}
	if _, ok := s.NextExpiry(T); ok {
		t.Error("NextExpiry at T should report nothing: the change already happened")
	}
	// Non-UTC expiry and non-UTC now compare as instants.
	loc := time.FixedZone("X", 3600)
	l2 := mk("192.0.2.1/32")
	l2.Expires = map[netip.Prefix]time.Time{pfx("192.0.2.1/32"): T.In(loc)}
	s2 := Build(l2)
	check(t, s2, T.Add(-1).In(loc), "192.0.2.1", true)
	check(t, s2, T.In(loc), "192.0.2.1", false)
	// A zero expiry in the map means permanent.
	l2.Expires[pfx("192.0.2.1/32")] = time.Time{}
	check(t, Build(l2), at(1<<30), "192.0.2.1", true)
}

func TestMappedPrefixes(t *testing.T) {
	// IPv4-mapped prefixes >= /96 count as IPv4, like lists.Normalize.
	l := lists.List{V6: []netip.Prefix{pfx("::ffff:10.0.0.0/120")}}
	s := Build(l)
	check(t, s, t0, "10.0.0.9", true)
	check(t, s, t0, "::ffff:10.0.0.9", true)
	check(t, s, t0, "10.0.1.9", false)
	if s.LenV4() != 1 || s.LenV6() != 0 {
		t.Errorf("v4 %d v6 %d", s.LenV4(), s.LenV6())
	}
	// Unmasked input is masked.
	check(t, Build(lists.List{V4: []netip.Prefix{netip.PrefixFrom(ip("10.1.2.3"), 16)}}), t0, "10.1.0.0", true)
}

func TestNilAndEmpty(t *testing.T) {
	var s *Set
	if s.Contains(ip("10.0.0.1"), t0) || s.Len() != 0 || s.LenV4() != 0 || s.LenV6() != 0 {
		t.Error("nil set not empty")
	}
	if _, ok := s.NextExpiry(t0); ok {
		t.Error("nil set has an expiry")
	}
	if s.Compact(t0) != nil {
		t.Error("nil Compact")
	}
	e := Build()
	if e.Len() != 0 || e.Contains(ip("::"), t0) || !e.Equal(nil) || !s.Equal(e) {
		t.Error("empty set")
	}
	if Build(lists.List{V4: []netip.Prefix{{}}}).Len() != 0 {
		t.Error("invalid prefix kept")
	}
}

func TestEqualAndCompact(t *testing.T) {
	a := Build(mk("10.0.0.0/25", "10.0.0.128/25", "10.1.0.0/16@10", "2001:db8::/48@20"))
	b := Build(mk("10.0.0.0/24", "10.1.0.0/17@10"), mk("10.1.128.0/17@10", "2001:db8::/48@5", "2001:db8::/48@20"))
	if !a.Equal(b) {
		t.Error("equivalent sets not Equal")
	}
	if a.Equal(Build(mk("10.0.0.0/24"))) {
		t.Error("different sets Equal")
	}
	if a.Compact(at(9)) != a {
		t.Error("Compact with nothing expired should return the set itself")
	}
	c := a.Compact(at(10))
	if c.LenV4() != 1 || c.LenV6() != 1 {
		t.Errorf("Compact(10): v4 %d v6 %d", c.LenV4(), c.LenV6())
	}
	if !c.Equal(Build(mk("10.0.0.0/24", "2001:db8::/48@20"))) {
		t.Error("Compact(10) not canonical")
	}
	if c := a.Compact(at(20)); c.LenV6() != 0 || len(c.times) != 0 || c.v4.exp != nil {
		t.Errorf("Compact(20) = %+v", c)
	}
}

// --- naive reference ---

type naiveEntry struct {
	p   netip.Prefix
	exp time.Time
}

func naive(ls []lists.List) []naiveEntry {
	var out []naiveEntry
	for _, l := range ls {
		for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
			for _, p := range fam {
				q, ok := canon(p)
				if ok {
					out = append(out, naiveEntry{q, l.Expires[p]})
				}
			}
		}
	}
	return out
}

func naiveContains(es []naiveEntry, a netip.Addr, now time.Time) bool {
	a = a.Unmap().WithZone("")
	for _, e := range es {
		if e.p.Contains(a) && (e.exp.IsZero() || now.Before(e.exp)) {
			return true
		}
	}
	return false
}

// lastAddr is the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	host := p.Addr().BitLen() - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// probes returns addresses around the boundaries of every entry.
func probes(es []naiveEntry, extra []netip.Addr) []netip.Addr {
	out := extra
	for _, e := range es {
		f, l := e.p.Addr(), lastAddr(e.p)
		out = append(out, f, l, f.Prev(), l.Next())
		if f.Is4() {
			out = append(out, netip.AddrFrom16(f.As16()))
		}
	}
	return out
}

func compareNaive(t testing.TB, ls []lists.List, extra []netip.Addr) {
	s := Build(ls...)
	es := naive(ls)
	addrs := probes(es, extra)
	nows := []time.Time{t0.Add(-time.Hour)}
	for _, e := range es {
		if !e.exp.IsZero() {
			nows = append(nows, e.exp.Add(-1), e.exp, e.exp.Add(1))
		}
	}
	slices.SortFunc(nows, time.Time.Compare)
	nows = slices.CompactFunc(nows, time.Time.Equal)
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	for _, now := range nows {
		for _, a := range addrs {
			if got, want := s.Contains(a, now), naiveContains(es, a, now); got != want {
				t.Fatalf("Contains(%v, %v) = %v, naive %v\ninput %v", a, now.Format(time.RFC3339Nano), got, want, ls)
			}
		}
		// NextExpiry: nothing changes before it, and something changes at it.
		next, ok := s.NextExpiry(now)
		changed := false
		for _, a := range addrs {
			before := naiveContains(es, a, now)
			if ok {
				if naiveContains(es, a, next.Add(-1)) != before {
					t.Fatalf("result for %v changed before NextExpiry(%v) = %v", a, now, next)
				}
				if naiveContains(es, a, next) != before {
					changed = true
				}
			} else if naiveContains(es, a, at(1<<30)) != before {
				t.Fatalf("NextExpiry(%v) reported none but %v changes", now, a)
			}
		}
		if ok && !changed {
			t.Fatalf("NextExpiry(%v) = %v but no probe changes then", now, next)
		}
	}
	// Compaction preserves results from its instant on.
	for _, now := range nows {
		c := s.Compact(now)
		for _, a := range addrs {
			if c.Contains(a, now) != s.Contains(a, now) {
				t.Fatalf("Compact(%v) changed result for %v", now, a)
			}
		}
	}
}

func randPrefix(r *rand.Rand, v6 bool) netip.Prefix {
	if !v6 {
		// Few distinct high bytes so prefixes overlap often.
		a := netip.AddrFrom4([4]byte{10, byte(r.IntN(3)), byte(r.IntN(4) * 64), byte(r.IntN(256))})
		if r.IntN(20) == 0 {
			a = netip.AddrFrom4([4]byte{byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32())})
		}
		return netip.PrefixFrom(a, 16+r.IntN(17)).Masked()
	}
	var b [16]byte
	b[0], b[1] = 0x20, 0x01
	b[2] = byte(r.IntN(2))
	b[15] = byte(r.IntN(256))
	b[8] = byte(r.IntN(2) * 0x80)
	if r.IntN(10) == 0 {
		b[0], b[1] = 0xff, 0xff
		for i := 2; i < 16; i++ {
			b[i] = 0xff
		}
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), 8+r.IntN(121)).Masked()
}

func randLists(r *rand.Rand) []lists.List {
	ls := make([]lists.List, 1+r.IntN(3))
	for i := range ls {
		l := &ls[i]
		for range r.IntN(25) {
			v6 := r.IntN(2) == 0
			p := randPrefix(r, v6)
			if v6 {
				l.V6 = append(l.V6, p)
			} else {
				l.V4 = append(l.V4, p)
			}
			if k := r.IntN(6); k >= 2 {
				if l.Expires == nil {
					l.Expires = map[netip.Prefix]time.Time{}
				}
				l.Expires[p] = at(k * 10)
			}
		}
	}
	return ls
}

func TestPropertyNaive(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 1000 {
		ls := randLists(r)
		var extra []netip.Addr
		for range 20 {
			extra = append(extra, randPrefix(r, r.IntN(2) == 0).Addr())
		}
		compareNaive(t, ls, extra)
	}
}

// TestMatchesNormalizedUnexpired checks the proxy against the input of the
// nftables path: lists.NormalizeEntries, then List.Unexpired(now), whose
// prefixes are what the kernel set holds at now.
func TestMatchesNormalizedUnexpired(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 400 {
		var entries []lists.Entry
		for range r.IntN(30) {
			e := lists.Entry{Prefix: randPrefix(r, r.IntN(2) == 0)}
			if k := r.IntN(5); k >= 2 {
				e.Expires = at(k * 10)
			}
			entries = append(entries, e)
		}
		l := lists.NormalizeEntries(entries)
		s := Build(l)
		var addrs []netip.Addr
		for _, e := range entries {
			addrs = append(addrs, e.Prefix.Addr(), lastAddr(e.Prefix), e.Prefix.Addr().Prev(), lastAddr(e.Prefix).Next())
		}
		for _, sec := range []int{0, 19, 20, 21, 29, 30, 40, 1000} {
			for _, d := range []time.Duration{-1, 0} {
				now := at(sec).Add(d)
				u := l.Unexpired(now)
				for _, a := range addrs {
					want := false
					for _, p := range append(u.V4, u.V6...) {
						if p.Contains(a) {
							want = true
						}
					}
					if got := s.Contains(a, now); got != want {
						t.Fatalf("Contains(%v, %v) = %v, nft input says %v", a, now, got, want)
					}
				}
			}
		}
		if !s.Equal(Build(l, l)) {
			t.Fatal("Build not idempotent under union with itself")
		}
	}
}

func TestConcurrent(t *testing.T) {
	s := Build(mk("10.0.0.0/8@10", "2001:db8::/32"))
	done := make(chan bool)
	for range 8 {
		go func() {
			ok := true
			for i := range 10000 {
				ok = ok && s.Contains(ip("10.1.2.3"), at(i%20)) == (i%20 < 10) && s.Contains(ip("2001:db8::5"), t0)
			}
			done <- ok
		}()
	}
	for range 8 {
		if !<-done {
			t.Error("concurrent lookup mismatch")
		}
	}
}

func TestContainsNoAlloc(t *testing.T) {
	s := Build(mk("10.0.0.0/8@10", "2001:db8::/32"))
	a4, a6, am := ip("10.1.2.3"), ip("2001:db8::1"), ip("::ffff:10.1.2.3")
	if n := testing.AllocsPerRun(1000, func() {
		s.Contains(a4, t0)
		s.Contains(a6, t0)
		s.Contains(am, t0)
	}); n != 0 {
		t.Errorf("Contains allocates %v", n)
	}
}

// --- fuzzing ---

// decodeFuzz turns bytes into lists. Per entry: a flag byte (bit 0 IPv6,
// bit 1 IPv4-mapped in V6, bits 2-3 list, bits 4-6 expiry choice), a
// length byte and 4 address bytes (IPv6 uses them at both ends of the
// address, so prefixes overlap often).
func decodeFuzz(data []byte) ([]lists.List, []netip.Addr) {
	ls := make([]lists.List, 4)
	var extra []netip.Addr
	for len(data) >= 6 {
		f, bl, a := data[0], data[1], [4]byte(data[2:6])
		data = data[6:]
		var p netip.Prefix
		switch {
		case f&1 == 0:
			p = netip.PrefixFrom(netip.AddrFrom4(a), int(bl)%33)
		case f&2 != 0:
			p = netip.PrefixFrom(netip.AddrFrom16(netip.AddrFrom4(a).As16()), int(bl)%129)
		default:
			var b [16]byte
			b[0], b[1], b[14], b[15] = a[0], a[1], a[2], a[3]
			p = netip.PrefixFrom(netip.AddrFrom16(b), int(bl)%129)
		}
		extra = append(extra, p.Addr())
		l := &ls[(f>>2)&3]
		p = p.Masked()
		if p.Addr().Is4() {
			l.V4 = append(l.V4, p)
		} else {
			l.V6 = append(l.V6, p)
		}
		if k := (f >> 4) & 7; k >= 3 {
			if l.Expires == nil {
				l.Expires = map[netip.Prefix]time.Time{}
			}
			if old, ok := l.Expires[p]; !ok || old.Before(at(int(k))) {
				l.Expires[p] = at(int(k))
			}
		}
	}
	return ls, extra
}

func FuzzNaive(f *testing.F) {
	f.Add([]byte{0, 24, 10, 0, 0, 0, 0x30, 32, 10, 0, 0, 5})
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0x71, 128, 255, 255, 255, 255})
	f.Add([]byte{3, 120, 192, 0, 2, 0, 0x40, 0, 0, 0, 0, 0, 0x50, 31, 255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		ls, extra := decodeFuzz(data)
		compareNaive(t, ls, extra)
	})
}

// --- benchmarks ---

func benchLists(n int) lists.List {
	r := rand.New(rand.NewPCG(5, 6))
	var l lists.List
	l.Expires = map[netip.Prefix]time.Time{}
	for i := range n {
		var p netip.Prefix
		if i%5 == 0 {
			var b [16]byte
			b[0], b[1] = 0x20, 0x01
			for j := 2; j < 8; j++ {
				b[j] = byte(r.Uint32())
			}
			p = netip.PrefixFrom(netip.AddrFrom16(b), 48+r.IntN(81)).Masked()
			l.V6 = append(l.V6, p)
		} else {
			u := r.Uint32()
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)}), 16+r.IntN(17)).Masked()
			l.V4 = append(l.V4, p)
		}
		if i%10 == 0 {
			l.Expires[p] = at(r.IntN(1000))
		}
	}
	return l
}

func BenchmarkBuild500k(b *testing.B) {
	l := benchLists(500_000)
	b.ReportAllocs()
	var s *Set
	for b.Loop() {
		s = Build(l)
	}
	b.ReportMetric(float64(s.Len()), "intervals")
}

func BenchmarkContains(b *testing.B) {
	s := Build(benchLists(500_000))
	r := rand.New(rand.NewPCG(7, 8))
	addrs := make([]netip.Addr, 4096)
	for i := range addrs {
		if i%2 == 0 {
			addrs[i] = netip.AddrFrom4([4]byte{byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32())})
		} else {
			var a [16]byte
			a[0], a[1] = 0x20, 0x01
			for j := 2; j < 16; j++ {
				a[j] = byte(r.Uint32())
			}
			addrs[i] = netip.AddrFrom16(a)
		}
	}
	now := at(500)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		s.Contains(addrs[i&4095], now)
		i++
	}
}
