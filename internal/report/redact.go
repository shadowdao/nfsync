package report

import (
	"regexp"
	"strings"
)

// maxErrorLen caps the error strings /status exposes (a failing rollback
// command or a source error can be long).
const maxErrorLen = 4096

// urlRE matches URL-like substrings: scheme, optional userinfo, host and
// path, optional query and fragment. Go's url.Error quotes the URL, so a
// quote ends the match.
var urlRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/?#\s"'<>]*@)?([^?#\s"'<>]*)(\?[^#\s"'<>]*)?(#[^\s"'<>]*)?`)

// Redact removes credentials from URLs embedded in s before it is exposed in
// /status: the whole userinfo (a user name can itself be a token) and any
// query string or fragment (pre-signed URLs such as X-Amz-Signature, access
// tokens). Error strings may embed URLs, e.g. url.Error after a redirect or a
// value echoed by a source library.
func Redact(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlRE.ReplaceAllStringFunc(s, func(m string) string {
		g := urlRE.FindStringSubmatch(m)
		var b strings.Builder
		b.WriteString(g[1])
		if g[2] != "" {
			b.WriteString("REDACTED@")
		}
		b.WriteString(g[3])
		if g[4] != "" {
			b.WriteString("?REDACTED")
		}
		if g[5] != "" {
			b.WriteString("#REDACTED")
		}
		return b.String()
	})
}

// redactError redacts s and caps its length.
func redactError(s string) string {
	s = Redact(s)
	if len(s) > maxErrorLen {
		s = s[:maxErrorLen] + "... (truncated)"
	}
	return s
}

func redactAll(ss []string) []string {
	if ss == nil {
		return nil
	}
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = redactError(s)
	}
	return out
}
