package tlshello

import (
	"errors"
	"fmt"
	"strings"
)

// Route sends the server names matching any of its SNI patterns to Backend.
//
// A pattern is an exact name ("www.example.com") or a wildcard "*.suffix" that matches any name
// ending in ".suffix", at any depth ("a.example.com" and "a.b.example.com" for
// "*.example.com"), but not the bare suffix ("example.com"). Matching ignores ASCII case.
type Route struct {
	SNI     []string
	Backend string
}

// Router maps server names to backend names.
//
// Routes are tried in order and the first route with a matching pattern wins; an exact pattern
// has no priority over an earlier wildcard (as with HAProxy's use_backend rules). To prefer an
// exact name over a wildcard that also covers it, list it first.
type Router struct {
	pats []pattern
	def  string
}

type pattern struct {
	s       string // lowercase; for a wildcard, the suffix with its leading dot (".example.com")
	wild    bool
	backend string
}

// maxPatternLen is the longest name a pattern may describe (DNS, without the trailing dot).
const maxPatternLen = 253

// NewRouter builds a Router from routes and the default backend def, which Backend returns
// when no pattern matches or there is no server name (def may be empty, meaning "no default";
// the caller decides what to do then).
//
// Patterns are lowercased and a single trailing dot is removed. A pattern must be a name of 1
// to 253 bytes made of non-empty labels of ASCII letters, digits, '-' and '_', optionally
// preceded by "*."; '*' anywhere else is rejected, as are a repeated pattern, a route without
// patterns and an empty backend. Errors name the route and pattern by index.
func NewRouter(routes []Route, def string) (*Router, error) {
	r := &Router{def: def}
	seen := make(map[string]bool)
	for i, rt := range routes {
		if rt.Backend == "" {
			return nil, fmt.Errorf("routes[%d].backend: empty", i)
		}
		if len(rt.SNI) == 0 {
			return nil, fmt.Errorf("routes[%d].sni: no patterns", i)
		}
		for j, p := range rt.SNI {
			pat, err := compile(p)
			if err != nil {
				return nil, fmt.Errorf("routes[%d].sni[%d]: %q: %w", i, j, p, err)
			}
			key := pat.s
			if pat.wild {
				key = "*" + key
			}
			if seen[key] {
				return nil, fmt.Errorf("routes[%d].sni[%d]: %q: repeated pattern", i, j, p)
			}
			seen[key] = true
			pat.backend = rt.Backend
			r.pats = append(r.pats, pat)
		}
	}
	return r, nil
}

func compile(p string) (pattern, error) {
	s := strings.ToLower(strings.TrimSuffix(p, "."))
	var pat pattern
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		pat.wild = true
		s = rest
	}
	if s == "" {
		return pat, errors.New("empty name")
	}
	if len(s) > maxPatternLen {
		return pat, errors.New("name longer than 253 bytes")
	}
	label := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '.':
			if label == 0 {
				return pat, errors.New("empty label")
			}
			label = 0
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			label++
		case c == '*':
			return pat, errors.New(`'*' is allowed only as a leading "*." label`)
		default:
			return pat, errors.New("invalid character")
		}
	}
	if label == 0 {
		return pat, errors.New("empty label")
	}
	if pat.wild {
		s = "." + s
	}
	pat.s = s
	return pat, nil
}

// Backend returns the backend of the first route with a pattern matching sni, or the default
// when none matches or sni is empty. sni may be in any case and may end in one dot. Backend
// does not allocate.
func (r *Router) Backend(sni []byte) string {
	if n := len(sni); n > 0 && sni[n-1] == '.' {
		sni = sni[:n-1]
	}
	if len(sni) == 0 {
		return r.def
	}
	for i := range r.pats {
		p := &r.pats[i]
		if p.wild {
			if len(sni) > len(p.s) && equalFold(sni[len(sni)-len(p.s):], p.s) {
				return p.backend
			}
		} else if len(sni) == len(p.s) && equalFold(sni, p.s) {
			return p.backend
		}
	}
	return r.def
}

// equalFold reports whether b equals the lowercase string s, ignoring ASCII case in b.
func equalFold(b []byte, s string) bool {
	for i := range len(s) {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}
