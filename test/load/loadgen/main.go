// Command loadgen drives the proxy load test (test/load, design note
// docs/design/builtin-proxy.md section 8.4). One static binary runs on every
// host of the test: as the backend's echo server, as the load generator and
// as the generator of the configs both proxies are given.
//
//	loadgen echo -listen :9000 [-proxy]
//	    Echo server. With -proxy it strips a PROXY v2 header first (the
//	    send_proxy_v2 variant).
//	loadgen rate -addr host:port -rate N -duration D [-src-list F]
//	    L1: connect, write 64 bytes, read them back, close; N new connections
//	    per second, open loop. With -src-list each connection starts with a
//	    PROXY v2 header whose source is a random address from the list.
//	loadgen lat -addr host:port -conns C -rate N -duration D [-src-list F]
//	    L3: C persistent connections, N 64-byte echoes per second in total;
//	    prints RTT percentiles.
//	loadgen hold -addr host:port -conns C -active A -duration D [-src-list F]
//	    L4/L5/L7: C concurrent connections, A of them echo once a second, the
//	    rest stay idle. Counts every failure and prints RTT percentiles.
//	loadgen lists -allow N -deny M -out DIR [-seed S] [-change P]
//	    Writes allow.txt and deny.txt (disjoint IPv4 prefixes) and stable.txt,
//	    the first 1000 allow entries. With -change P it rewrites P percent of
//	    the entries of existing lists in DIR, never those in stable.txt. The
//	    same -seed gives the same lists on every host.
//	loadgen configs -lists DIR -backend host -out DIR
//	    Writes the built-in proxy's config.json and an equivalent haproxy.cfg
//	    (the config nfsync 0.2.0 rendered) for the same listeners.
//
// Every load mode prints one JSON object on stdout when it ends.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: loadgen echo|rate|lat|hold|lists|configs ...")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "echo":
		err = echo(args)
	case "rate":
		err = rate(args)
	case "lat":
		err = lat(args)
	case "hold":
		err = hold(args)
	case "lists":
		err = lists(args)
	case "configs":
		err = configs(args)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

const msgSize = 64

func raiseNofile() {
	var r syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r) == nil && r.Cur < r.Max {
		r.Cur = r.Max
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &r)
	}
}

// ---- PROXY v2 ----

var v2sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

func proxyHeader(src netip.Addr, srcPort uint16, dst netip.AddrPort) []byte {
	b := make([]byte, 0, 28)
	b = append(b, v2sig...)
	b = append(b, 0x21, 0x11, 0, 12) // PROXY, TCP over IPv4, length 12
	s4, d4 := src.As4(), dst.Addr().Unmap().As4()
	b = append(b, s4[:]...)
	b = append(b, d4[:]...)
	b = binary.BigEndian.AppendUint16(b, srcPort)
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	return b
}

func stripProxy(r *bufio.Reader) error {
	h, err := r.Peek(16)
	if err != nil {
		return err
	}
	if string(h[:12]) != string(v2sig) {
		return errors.New("no PROXY v2 header")
	}
	n := 16 + int(binary.BigEndian.Uint16(h[14:16]))
	_, err = r.Discard(n)
	return err
}

// srcPicker draws random source addresses from a list of IPv4 prefixes.
type srcPicker struct{ pfx []netip.Prefix }

func loadPicker(path string) (*srcPicker, error) {
	if path == "" {
		return nil, nil
	}
	pfx, err := readPrefixes(path)
	if err != nil {
		return nil, err
	}
	if len(pfx) == 0 {
		return nil, fmt.Errorf("%s: no prefixes", path)
	}
	return &srcPicker{pfx: pfx}, nil
}

func (s *srcPicker) pick() netip.Addr {
	p := s.pfx[rand.IntN(len(s.pfx))]
	a := p.Addr().As4()
	base := binary.BigEndian.Uint32(a[:])
	if host := 32 - p.Bits(); host > 0 {
		base |= rand.Uint32() & (1<<host - 1)
	}
	binary.BigEndian.PutUint32(a[:], base)
	return netip.AddrFrom4(a)
}

func readPrefixes(path string) ([]netip.Prefix, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(l)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ---- echo server ----

func echo(args []string) error {
	fs := flag.NewFlagSet("echo", flag.ExitOnError)
	listen := fs.String("listen", ":9000", "listen address")
	px := fs.Bool("proxy", false, "strip a PROXY v2 header first")
	_ = fs.Parse(args)
	raiseNofile()
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	for {
		c, err := l.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		go func() {
			defer c.Close()
			r := bufio.NewReaderSize(c, 4096)
			if *px {
				if err := stripProxy(r); err != nil {
					return
				}
			}
			buf := make([]byte, 4096)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					if _, werr := c.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

// ---- results ----

type hist struct {
	mu sync.Mutex
	v  []time.Duration
}

func (h *hist) add(d time.Duration) {
	h.mu.Lock()
	h.v = append(h.v, d)
	h.mu.Unlock()
}

func (h *hist) pct() map[string]float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]float64{"n": float64(len(h.v))}
	if len(h.v) == 0 {
		return out
	}
	slices.Sort(h.v)
	q := func(p float64) float64 {
		i := int(p * float64(len(h.v)-1))
		return float64(h.v[i].Nanoseconds()) / 1e3
	}
	out["p50_us"], out["p90_us"], out["p99_us"], out["p999_us"], out["max_us"] = q(0.5), q(0.9), q(0.99), q(0.999), q(1)
	return out
}

type errCount struct {
	mu sync.Mutex
	m  map[string]int64
}

func (e *errCount) add(kind string, err error) {
	if err != nil {
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			kind += ":refused"
		case errors.Is(err, syscall.ECONNRESET):
			kind += ":reset"
		case errors.Is(err, io.EOF):
			kind += ":eof"
		case errors.Is(err, syscall.EADDRNOTAVAIL):
			kind += ":no_port"
		default:
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				kind += ":timeout"
			} else {
				kind += ":other"
			}
		}
	}
	e.mu.Lock()
	if e.m == nil {
		e.m = map[string]int64{}
	}
	e.m[kind]++
	e.mu.Unlock()
}

func (e *errCount) total() (n int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.m {
		n += v
	}
	return n
}

func printJSON(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func sigCtx(d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx2, cancel2 := context.WithTimeout(ctx, d)
	return ctx2, func() { cancel2(); cancel() }
}

// dialSend connects and, with a picker, sends the PROXY header.
func dialSend(addr string, dst netip.AddrPort, src *srcPicker, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0) // the client closes first: no TIME_WAIT on the generator
	}
	if src != nil {
		if _, err := c.Write(proxyHeader(src.pick(), uint16(1024+rand.IntN(60000)), dst)); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

func roundTrip(c net.Conn, msg, buf []byte, timeout time.Duration) (time.Duration, error) {
	_ = c.SetDeadline(time.Now().Add(timeout))
	t := time.Now()
	if _, err := c.Write(msg); err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return 0, err
	}
	d := time.Since(t)
	if string(buf) != string(msg) {
		return d, errors.New("echo mismatch")
	}
	return d, nil
}

func resolveDst(addr string) (netip.AddrPort, error) {
	ta, err := net.ResolveTCPAddr("tcp4", addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return ta.AddrPort(), nil
}

func message() []byte {
	m := make([]byte, msgSize)
	for i := range m {
		m[i] = byte('a' + i%26)
	}
	return m
}

// ---- L1: connection rate ----

func rate(args []string) error {
	fs := flag.NewFlagSet("rate", flag.ExitOnError)
	addr := fs.String("addr", "", "target host:port")
	n := fs.Int("rate", 1000, "new connections per second")
	dur := fs.Duration("duration", 30*time.Second, "duration")
	srcList := fs.String("src-list", "", "send PROXY v2 with sources from this prefix list")
	timeout := fs.Duration("timeout", 2*time.Second, "per-connection timeout")
	maxInflight := fs.Int("max-inflight", 20000, "cap on connections in progress")
	_ = fs.Parse(args)
	raiseNofile()
	dst, err := resolveDst(*addr)
	if err != nil {
		return err
	}
	src, err := loadPicker(*srcList)
	if err != nil {
		return err
	}
	ctx, cancel := sigCtx(*dur)
	defer cancel()
	msg := message()
	var (
		h        hist
		errs     errCount
		ok, sent atomic.Int64
		skipped  atomic.Int64
		wg       sync.WaitGroup
		sem      = make(chan struct{}, *maxInflight)
	)
	// Open loop: ticks every 1ms and starts the connections due by then, so
	// a slow proxy shows up as errors and latency, not as a lower offered rate.
	start := time.Now()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	var due int64
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
		}
		want := int64(time.Since(start).Seconds() * float64(*n))
		for ; due < want; due++ {
			select {
			case sem <- struct{}{}:
			default:
				skipped.Add(1)
				continue
			}
			sent.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				buf := make([]byte, msgSize)
				t := time.Now()
				c, err := dialSend(*addr, dst, src, *timeout)
				if err != nil {
					errs.add("dial", err)
					return
				}
				defer c.Close()
				if _, err := roundTrip(c, msg, buf, *timeout); err != nil {
					errs.add("echo", err)
					return
				}
				h.add(time.Since(t))
				ok.Add(1)
			}()
		}
	}
	elapsed := time.Since(start)
	wg.Wait()
	fails := errs.total() + skipped.Load()
	attempted := sent.Load() + skipped.Load()
	res := map[string]any{
		"mode": "rate", "addr": *addr, "target_rate": *n, "seconds": elapsed.Seconds(),
		"attempted": attempted, "ok": ok.Load(), "failed": fails, "skipped_inflight_cap": skipped.Load(),
		"achieved_rate": float64(ok.Load()) / elapsed.Seconds(),
		"error_pct":     100 * float64(fails) / float64(max(attempted, 1)),
		"errors":        errs.m, "conn_latency": h.pct(), "proxy_header": src != nil,
	}
	printJSON(res)
	return nil
}

// ---- L3: latency over persistent connections ----

func lat(args []string) error {
	fs := flag.NewFlagSet("lat", flag.ExitOnError)
	addr := fs.String("addr", "", "target host:port")
	conns := fs.Int("conns", 100, "persistent connections")
	n := fs.Int("rate", 1000, "requests per second in total")
	dur := fs.Duration("duration", 60*time.Second, "duration")
	warm := fs.Duration("warmup", 5*time.Second, "samples discarded at the start")
	srcList := fs.String("src-list", "", "send PROXY v2 with sources from this prefix list")
	_ = fs.Parse(args)
	raiseNofile()
	dst, err := resolveDst(*addr)
	if err != nil {
		return err
	}
	src, err := loadPicker(*srcList)
	if err != nil {
		return err
	}
	cs := make([]net.Conn, *conns)
	for i := range cs {
		if cs[i], err = dialSend(*addr, dst, src, 5*time.Second); err != nil {
			return fmt.Errorf("connection %d: %w", i, err)
		}
		defer cs[i].Close()
	}
	ctx, cancel := sigCtx(*dur + *warm)
	defer cancel()
	var (
		h    hist
		errs errCount
		wg   sync.WaitGroup
		done atomic.Int64
	)
	per := time.Duration(float64(time.Second) * float64(*conns) / float64(*n))
	start := time.Now()
	for i, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg, buf := message(), make([]byte, msgSize)
			// Spread the connections' send times over one period.
			next := start.Add(per * time.Duration(i) / time.Duration(len(cs)))
			for {
				if d := time.Until(next); d > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(d):
					}
				} else if ctx.Err() != nil {
					return
				}
				next = next.Add(per)
				rtt, err := roundTrip(c, msg, buf, 5*time.Second)
				if err != nil {
					errs.add("echo", err)
					return
				}
				done.Add(1)
				if time.Since(start) > *warm {
					h.add(rtt)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start) - *warm
	printJSON(map[string]any{
		"mode": "lat", "addr": *addr, "conns": *conns, "target_rate": *n,
		"achieved_rate": float64(len(h.v)) / elapsed.Seconds(),
		"failed":        errs.total(), "errors": errs.m, "rtt": h.pct(), "proxy_header": src != nil,
	})
	return nil
}

// ---- L4/L5/L7: many concurrent connections ----

func hold(args []string) error {
	fs := flag.NewFlagSet("hold", flag.ExitOnError)
	addr := fs.String("addr", "", "target host:port")
	conns := fs.Int("conns", 50000, "concurrent connections")
	active := fs.Int("active", 1000, "connections that echo once a second")
	dur := fs.Duration("duration", 30*time.Minute, "how long to hold them once all are open")
	openRate := fs.Int("open-rate", 2000, "connections opened per second")
	srcList := fs.String("src-list", "", "send PROXY v2 with sources from this prefix list")
	report := fs.Duration("report", 30*time.Second, "progress line on stderr every")
	_ = fs.Parse(args)
	raiseNofile()
	dst, err := resolveDst(*addr)
	if err != nil {
		return err
	}
	src, err := loadPicker(*srcList)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var (
		h          hist
		errs       errCount
		open, lost atomic.Int64
		wg         sync.WaitGroup
		dialing    sync.WaitGroup
	)
	holdCtx, holdCancel := context.WithCancel(ctx)
	defer holdCancel()
	start := time.Now()
	stopReport := make(chan struct{})
	go func() {
		t := time.NewTicker(*report)
		defer t.Stop()
		for {
			select {
			case <-stopReport:
				return
			case <-t.C:
				fmt.Fprintf(os.Stderr, "%s open=%d lost=%d errors=%d samples=%d\n",
					time.Since(start).Round(time.Second), open.Load(), lost.Load(), errs.total(), func() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.v) }())
			}
		}
	}()
	// 100 ticks a second, openRate/100 connections each.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	perTick := max(*openRate/100, 1)
	opened := 0
	for opened < *conns && ctx.Err() == nil {
		<-tick.C
		for j := 0; j < perTick && opened < *conns; j++ {
			isActive := opened < *active
			opened++
			// Dial in the goroutine: one slow handshake must not hold
			// back the opening rate.
			wg.Add(1)
			dialing.Add(1)
			go func() {
				defer wg.Done()
				c, err := dialSend(*addr, dst, src, 5*time.Second)
				dialing.Done()
				if err != nil {
					errs.add("dial", err)
					return
				}
				open.Add(1)
				defer c.Close()
				msg, buf := message(), make([]byte, msgSize)
				if isActive {
					t := time.NewTicker(time.Second)
					defer t.Stop()
					for {
						select {
						case <-holdCtx.Done():
							open.Add(-1)
							return
						case <-t.C:
						}
						rtt, err := roundTrip(c, msg, buf, 5*time.Second)
						if err != nil {
							errs.add("echo", err)
							open.Add(-1)
							lost.Add(1)
							return
						}
						h.add(rtt)
					}
				}
				// Idle: a read that returns before the end means the
				// proxy closed the connection.
				go func() { <-holdCtx.Done(); _ = c.SetReadDeadline(time.Now()) }()
				_, err = c.Read(buf[:1])
				open.Add(-1)
				if holdCtx.Err() == nil {
					errs.add("idle", err)
					lost.Add(1)
				}
			}()
		}
	}
	dialing.Wait()
	openSecs := time.Since(start).Seconds()
	peak := open.Load()
	select {
	case <-ctx.Done():
	case <-time.After(*dur):
	}
	holdCancel()
	wg.Wait()
	close(stopReport)
	printJSON(map[string]any{
		"mode": "hold", "addr": *addr, "conns": *conns, "active": *active,
		"open_seconds": openSecs, "peak_open": peak, "lost": lost.Load(),
		"failed": errs.total(), "errors": errs.m, "rtt": h.pct(), "proxy_header": src != nil,
	})
	return nil
}

// ---- lists ----

func lists(args []string) error {
	fs := flag.NewFlagSet("lists", flag.ExitOnError)
	nAllow := fs.Int("allow", 50000, "allow list entries")
	nDeny := fs.Int("deny", 10000, "deny list entries")
	out := fs.String("out", ".", "directory")
	seed := fs.Uint64("seed", 1, "random seed")
	change := fs.Int("change", 0, "rewrite this percentage of the existing lists' entries")
	_ = fs.Parse(args)
	r := rand.New(rand.NewPCG(*seed, uint64(time.Now().UnixNano())))
	if *change == 0 {
		r = rand.New(rand.NewPCG(*seed, *seed))
	}
	// Allow entries: /24s in 10.0.0.0/8 minus the VPC range is not needed:
	// the sources are only ever claimed in PROXY headers. Allow uses
	// 11.0.0.0/8-ish space (/24s), deny uses /28s in 100.64.0.0/10, so the
	// two never overlap and denied clients are never in an allow entry.
	gen := func(seen map[netip.Prefix]bool, deny bool) netip.Prefix {
		for {
			var a [4]byte
			var bits int
			if deny {
				binary.BigEndian.PutUint32(a[:], 0x64400000|r.Uint32()&0x003ffff0) // 100.64/10, /28
				bits = 28
			} else {
				binary.BigEndian.PutUint32(a[:], 0x0b000000|r.Uint32()&0x00ffff00) // 11/8, /24
				bits = 24
			}
			p := netip.PrefixFrom(netip.AddrFrom4(a), bits)
			if !seen[p] {
				seen[p] = true
				return p
			}
		}
	}
	write := func(name string, n int, deny bool) error {
		path := filepath.Join(*out, name)
		seen := map[netip.Prefix]bool{}
		var cur []netip.Prefix
		if *change > 0 {
			old, err := readPrefixes(path)
			if err != nil {
				return err
			}
			cur = old
			for _, p := range cur {
				seen[p] = true
			}
			// The first stableN entries never change: the load
			// generator claims its sources from them (stable.txt), so
			// the updates of L5 never reject the test's own clients.
			stableN := min(1000, len(cur)/10)
			for i := 0; i < len(cur)*(*change)/100; i++ {
				j := stableN + r.IntN(len(cur)-stableN)
				delete(seen, cur[j])
				cur[j] = gen(seen, deny)
			}
		} else {
			for range n {
				cur = append(cur, gen(seen, deny))
			}
		}
		var b strings.Builder
		for _, p := range cur {
			b.WriteString(p.String())
			b.WriteByte('\n')
		}
		return os.WriteFile(path, []byte(b.String()), 0o644)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := write("allow.txt", *nAllow, false); err != nil {
		return err
	}
	if *change == 0 {
		all, err := readPrefixes(filepath.Join(*out, "allow.txt"))
		if err != nil {
			return err
		}
		var b strings.Builder
		for _, p := range all[:min(1000, len(all)/10)] {
			b.WriteString(p.String())
			b.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(*out, "stable.txt"), []byte(b.String()), 0o644); err != nil {
			return err
		}
	}
	return write("deny.txt", *nDeny, true)
}

// ---- configs ----

// echoPorts are the echo backend's servers. Four, not one: a proxy with
// one source address keeps each server's connections in one ephemeral port
// range, and Linux connect() gets very expensive once the even half of the
// range (about 32k ports) is in use: both engines saturated a c7g.large at
// about 32k connections to a single server, an artifact of the topology
// rather than a property of either proxy.
var echoPorts = []int{9000, 9010, 9011, 9012}

// Listeners of the test, the same for both proxies:
//
//	8443 plain      -> backend plain  (echo :9000)
//	8444 PROXY in, allow/deny lists -> backend echo
//	8445 plain      -> backend pv2 (echo -proxy :9002, send_proxy_v2)
//	5201 plain      -> iperf3 :5201
//
// Health checks are on, at the nfsync defaults (2s, fall 3, rise 2).
func configs(args []string) error {
	fs := flag.NewFlagSet("configs", flag.ExitOnError)
	listDir := fs.String("lists", ".", "directory with allow.txt and deny.txt")
	backend := fs.String("backend", "", "backend host address")
	out := fs.String("out", ".", "output directory")
	version := fs.Int("version", 1, "manifest version for config.json")
	_ = fs.Parse(args)
	if *backend == "" {
		return errors.New("-backend is required")
	}
	allow, err := readPrefixes(filepath.Join(*listDir, "allow.txt"))
	if err != nil {
		return err
	}
	deny, err := readPrefixes(filepath.Join(*listDir, "deny.txt"))
	if err != nil {
		return err
	}
	type entry struct {
		P string `json:"p"`
	}
	ents := func(ps []netip.Prefix) map[string]any {
		// The handoff format wants entries sorted by address, then length
		// (handoff.comparePrefix); the lists are IPv4 only.
		ps = slices.Clone(ps)
		slices.SortFunc(ps, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		e := make([]entry, len(ps))
		for i, p := range ps {
			e[i] = entry{P: p.String()}
		}
		return map[string]any{"entries": e}
	}
	hc := map[string]any{"enabled": true, "interval": "2s", "fall": 3, "rise": 2}
	listener := func(name string, port int, be string, px bool) map[string]any {
		l := map[string]any{
			"name": name, "address": "0.0.0.0", "port": port, "backend": be, "accept_proxy": px,
			"max_connections": 0, "max_staleness": "0s", "on_failure": "closed",
			"drop_established": false, "max_kills": 0,
		}
		if px {
			l["allow"], l["deny"] = []string{"allow"}, []string{"deny"}
		}
		return l
	}
	server := func(ports ...int) []map[string]any {
		var out []map[string]any
		for i, port := range ports {
			out = append(out, map[string]any{"name": fmt.Sprintf("s%d", i+1), "address": fmt.Sprintf("%s:%d", *backend, port)})
		}
		return out
	}
	cfg := map[string]any{
		"format": 1, "manifest_version": *version,
		"manifest_sha256": strings.Repeat("ab", 32),
		"local": map[string]any{
			"allow_fail_open": false, "revocation": true, "max_connections": 0,
			"log_connections": "denied", "log_rate": 1000,
		},
		"proxy": map[string]any{
			"listeners": []any{
				listener("plain", 8443, "echo", false),
				listener("lists", 8444, "echo", true),
				listener("pv2", 8445, "echo-pv2", false),
				listener("iperf", 5201, "iperf3", false),
			},
			"backends": []any{
				map[string]any{"name": "echo", "balance": "roundrobin", "servers": server(echoPorts...), "health_check": hc, "send_proxy_v2": false},
				map[string]any{"name": "echo-pv2", "balance": "roundrobin", "servers": server(9002), "health_check": hc, "send_proxy_v2": true},
				map[string]any{"name": "iperf3", "balance": "roundrobin", "servers": server(5201), "health_check": hc, "send_proxy_v2": false},
			},
			"timeouts":         map[string]any{"connect": "5s", "client": "1h0m0s", "server": "1h0m0s", "proxy_header": "3s"},
			"resolve_interval": "30s",
		},
		"lists": map[string]any{"allow": ents(allow), "deny": ents(deny)},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(*out, "haproxy", "lists"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "config.json"), b, 0o640); err != nil {
		return err
	}
	acl := func(name string, ps []netip.Prefix) error {
		var s strings.Builder
		fmt.Fprintf(&s, "# nfsync list %q: %d prefixes\n", name, len(ps))
		for _, p := range ps {
			s.WriteString(p.String())
			s.WriteByte('\n')
		}
		return os.WriteFile(filepath.Join(*out, "haproxy", "lists", name+".acl"), []byte(s.String()), 0o644)
	}
	if err := acl("allow", allow); err != nil {
		return err
	}
	if err := acl("deny", deny); err != nil {
		return err
	}
	// Exactly what nfsync 0.2.0 rendered (internal/apply/haproxy/render.go
	// at v0.2.0): no maxconn (HAProxy derives it from LimitNOFILE, which
	// the 0.2.0 drop-in set) and no hard-stop-after.
	hcfg := fmt.Sprintf(`# Equivalent of the config nfsync 0.2.0 rendered for these listeners.
global
    default-path config

defaults
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h

frontend plain
    bind *:8443
    default_backend echo

frontend lists
    bind *:8444 accept-proxy
    acl nfsync_deny src -f lists/deny.acl
    tcp-request session reject if nfsync_deny
    acl nfsync_allow src -f lists/allow.acl
    tcp-request session reject unless nfsync_allow
    default_backend echo

frontend pv2
    bind *:8445
    default_backend echo-pv2

frontend iperf
    bind *:5201
    default_backend iperf3

backend echo
    balance roundrobin
    default-server check inter 2s fall 3 rise 2
    server s1 %[1]s:9000
    server s2 %[1]s:9010
    server s3 %[1]s:9011
    server s4 %[1]s:9012

backend echo-pv2
    balance roundrobin
    default-server check inter 2s fall 3 rise 2 send-proxy-v2 check-send-proxy
    server s1 %[1]s:9002

backend iperf3
    balance roundrobin
    default-server check inter 2s fall 3 rise 2
    server s1 %[1]s:5201
`, *backend)
	return os.WriteFile(filepath.Join(*out, "haproxy", "haproxy.cfg"), []byte(hcfg), 0o644)
}
