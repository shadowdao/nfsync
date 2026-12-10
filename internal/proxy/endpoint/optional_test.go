package endpoint

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

const fuzzRequest = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"

// pipeRead writes in to one end of a pipe (then closes it) and reads the
// other end through an optConn until EOF or an error.
func pipeRead(t testing.TB, in []byte, timeout time.Duration) ([]byte, error) {
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		a.Write(in)
		a.Close()
	}()
	c := newOptConn(b, time.Now().Add(timeout))
	out, err := io.ReadAll(c)
	return out, err
}

func v2Local(tlv []byte) []byte {
	h := proxyproto.AppendV2Local(nil)
	h = append(h, tlv...)
	h[14], h[15] = byte(len(tlv)>>8), byte(len(tlv))
	return h
}

func TestOptConnStrip(t *testing.T) {
	v2, err := proxyproto.AppendV2(nil, netip.MustParseAddrPort("198.51.100.7:51544"), netip.MustParseAddrPort("10.0.0.1:9181"))
	if err != nil {
		t.Fatal(err)
	}
	noop := []byte{proxyproto.TypeNOOP, 0, 3, 1, 2, 3}
	for name, prefix := range map[string][]byte{
		"none":         nil,
		"v1":           []byte("PROXY TCP4 198.51.100.7 10.0.0.1 51544 9181\r\n"),
		"v1_unknown":   []byte("PROXY UNKNOWN\r\n"),
		"v2_proxy":     v2,
		"v2_local":     v2Local(nil),
		"v2_local_tlv": v2Local(noop),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := pipeRead(t, append(append([]byte(nil), prefix...), fuzzRequest...), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != fuzzRequest {
				t.Fatalf("got %q", out)
			}
		})
	}
}

func TestOptConnNotAHeader(t *testing.T) {
	for _, in := range []string{"P", "PROX", "\r\n\r\n", "PROXGET / HTTP/1.0\r\n\r\n", "\x00\x01"} {
		out, err := pipeRead(t, []byte(in), time.Second)
		if err != nil || string(out) != in {
			t.Errorf("%q: got %q, %v", in, out, err)
		}
	}
}

func TestOptConnMalformed(t *testing.T) {
	bad := v2Local(nil)
	bad[12] = 0x30 // version 3
	for name, in := range map[string][]byte{
		"v1_garbage":   []byte("PROXY FOO\r\n" + fuzzRequest),
		"v2_version":   append(bad, fuzzRequest...),
		"v2_truncated": v2Local(nil)[:14],
	} {
		t.Run(name, func(t *testing.T) {
			out, err := pipeRead(t, in, time.Second)
			if err == nil || len(out) != 0 {
				t.Fatalf("got %q, %v; want an error and no bytes", out, err)
			}
		})
	}
}

func TestOptConnHeaderTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go a.Write(proxyproto.AppendV2Local(nil)[:13]) // never completes
	c := newOptConn(b, time.Now().Add(100*time.Millisecond))
	start := time.Now()
	_, err := c.Read(make([]byte, 64))
	if !errors.Is(err, ErrHeaderTimeout) {
		t.Fatalf("err = %v, want ErrHeaderTimeout", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	// The connection is closed.
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("write after header timeout succeeded")
	}
}

// The user's read deadline survives the header phase.
func TestOptConnUserDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	c := newOptConn(b, time.Now().Add(time.Hour))
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	go a.Write([]byte("G"))
	buf := make([]byte, 8)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "G" {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	if _, err := c.Read(buf); !isTimeout(err) {
		t.Fatalf("second read: %v, want the user's deadline", err)
	}
}

func FuzzOptionalProxy(f *testing.F) {
	v2, _ := proxyproto.AppendV2(nil, netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:2"))
	for _, s := range [][]byte{nil, []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"), []byte("PROXY UNKNOWN\r\n"),
		v2, v2Local(nil), v2Local([]byte{4, 0, 1, 0}), []byte("PROX"), []byte("\r\n\r\n\x00\r\nQUIT\n")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, prefix []byte) {
		if len(prefix) > 4096 {
			return
		}
		in := append(append([]byte(nil), prefix...), fuzzRequest...)
		out, err := pipeRead(t, in, 5*time.Second)
		if err != nil {
			if len(out) != 0 {
				t.Fatalf("error %v after delivering %q", err, out)
			}
			return // closed
		}
		if !bytes.HasSuffix(in, out) {
			t.Fatalf("delivered %q is not a suffix of the input", out)
		}
		k := len(in) - len(out)
		if k == 0 {
			if proxyproto.Detect(in) != proxyproto.SignatureNone {
				t.Fatalf("PROXY signature delivered unchanged: %q", in)
			}
			return
		}
		if _, n, perr := proxyproto.Parse(in); perr != nil || n != k {
			t.Fatalf("stripped %d bytes, Parse says n=%d err=%v", k, n, perr)
		}
	})
}
