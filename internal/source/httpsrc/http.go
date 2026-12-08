// Package httpsrc implements a source.Source over HTTP(S) with conditional
// requests (ETag / If-None-Match).
package httpsrc

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
)

// Source fetches objects relative to a base URL.
type Source struct {
	base     *url.URL
	client   *http.Client
	maxBytes int64
	ua       string
}

// Options configures a Source.
type Options struct {
	Timeout   time.Duration // per request; default 30s
	MaxBytes  int64         // per object; default 256 MiB
	UserAgent string        // default "nfsync"
	Client    *http.Client  // optional; overrides Timeout
}

// New returns a Source for base (http or https). Objects are resolved as
// base + "/" + path.
func New(base string, o Options) (*Source, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("source: bad URL %q: %v", base, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("source: URL %q must be http or https", base)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("source: URL %q must not have a query or fragment", base)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	s := &Source{base: u, client: o.Client, maxBytes: o.MaxBytes, ua: o.UserAgent}
	if s.client == nil {
		t := o.Timeout
		if t <= 0 {
			t = 30 * time.Second
		}
		s.client = &http.Client{Timeout: t}
	}
	if s.maxBytes <= 0 {
		s.maxBytes = 256 << 20
	}
	if s.ua == "" {
		s.ua = "nfsync"
	}
	return s, nil
}

// Fetch implements source.Source.
func (s *Source) Fetch(ctx context.Context, p, lastETag string) ([]byte, string, bool, error) {
	rel, err := file.CleanRel(p)
	if err != nil {
		return nil, "", false, err
	}
	u := s.base.ResolveReference(&url.URL{Path: rel})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", s.ua)
	if lastETag != "" {
		req.Header.Set("If-None-Match", lastETag)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("source: GET %s: %w", u.Redacted(), err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil, lastETag, false, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, rel)
	case resp.StatusCode != http.StatusOK:
		return nil, "", false, fmt.Errorf("source: GET %s: %s", u.Redacted(), resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBytes+1))
	if err != nil {
		return nil, "", false, fmt.Errorf("source: GET %s: %w", u.Redacted(), err)
	}
	if int64(len(data)) > s.maxBytes {
		return nil, "", false, fmt.Errorf("source: %s exceeds %d bytes", rel, s.maxBytes)
	}
	return data, resp.Header.Get("ETag"), true, nil
}
