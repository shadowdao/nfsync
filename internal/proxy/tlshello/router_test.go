package tlshello

import (
	"strings"
	"testing"
)

func TestRouter(t *testing.T) {
	r, err := NewRouter([]Route{
		{SNI: []string{"api.example.com"}, Backend: "api"},
		{SNI: []string{"*.dev.example.com", "dev.example.com"}, Backend: "dev"},
		{SNI: []string{"*.example.com"}, Backend: "wild"},
		{SNI: []string{"exact.dev.example.com"}, Backend: "shadowed"}, // after a matching wildcard
		{SNI: []string{"Upper.Example.NET."}, Backend: "upper"},
		{SNI: []string{"*.net"}, Backend: "net"},
	}, "default")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"api.example.com":        "api",
		"API.Example.COM":        "api",
		"api.example.com.":       "api",
		"a.dev.example.com":      "dev",
		"a.b.c.dev.example.com":  "dev",
		"dev.example.com":        "dev",
		"DEV.EXAMPLE.COM.":       "dev",
		"exact.dev.example.com":  "dev", // first match in order wins
		"www.example.com":        "wild",
		"x.y.example.com":        "wild",
		"example.com":            "default", // bare suffix
		"badexample.com":         "default",
		".example.com":           "default",
		"api.example.com..":      "default",
		"upper.example.net":      "upper",
		"other.net":              "net",
		"net":                    "default",
		"":                       "default",
		".":                      "default",
		"example.org":            "default",
		"api.example.com.evil.x": "default",
	}
	for in, want := range cases {
		if got := r.Backend([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := r.Backend(nil); got != "default" {
		t.Errorf("nil: %q", got)
	}
	if n := testing.AllocsPerRun(100, func() { r.Backend([]byte("X.Y.Dev.Example.com.")) }); n != 0 {
		t.Errorf("Backend allocates %v", n)
	}

	empty, err := NewRouter(nil, "")
	if err != nil || empty.Backend([]byte("a")) != "" {
		t.Fatal("empty router")
	}
}

func TestNewRouterErrors(t *testing.T) {
	cases := []struct {
		routes []Route
		want   string
	}{
		{[]Route{{SNI: []string{"a"}}}, "routes[0].backend"},
		{[]Route{{Backend: "b"}}, "routes[0].sni: no patterns"},
		{[]Route{{SNI: []string{""}, Backend: "b"}}, "routes[0].sni[0]"},
		{[]Route{{SNI: []string{"."}, Backend: "b"}}, "empty name"},
		{[]Route{{SNI: []string{"*."}, Backend: "b"}}, "'*'"},
		{[]Route{{SNI: []string{"*"}, Backend: "b"}}, "'*'"},
		{[]Route{{SNI: []string{"a.*.b"}, Backend: "b"}}, "'*'"},
		{[]Route{{SNI: []string{"*a.b"}, Backend: "b"}}, "'*'"},
		{[]Route{{SNI: []string{"*.*.b"}, Backend: "b"}}, "'*'"},
		{[]Route{{SNI: []string{"a..b"}, Backend: "b"}}, "empty label"},
		{[]Route{{SNI: []string{".a"}, Backend: "b"}}, "empty label"},
		{[]Route{{SNI: []string{"a b"}, Backend: "b"}}, "invalid character"},
		{[]Route{{SNI: []string{"a\x00"}, Backend: "b"}}, "invalid character"},
		{[]Route{{SNI: []string{strings.Repeat("a.", 128)}, Backend: "b"}}, "longer than 253"},
		{[]Route{{SNI: []string{"ok", "x"}, Backend: "b"}, {SNI: []string{"y", "OK."}, Backend: "c"}}, "routes[1].sni[1]: \"OK.\": repeated"},
	}
	for _, c := range cases {
		_, err := NewRouter(c.routes, "d")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.routes, err, c.want)
		}
	}
	if _, err := NewRouter([]Route{{SNI: []string{"*.a", "a", "x_y.a-b.c0"}, Backend: "b"}}, ""); err != nil {
		t.Error(err)
	}
}
