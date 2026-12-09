// Package consulsrc implements a source.Source over the Consul KV HTTP API
// (GET /v1/kv/<key>?raw), with blocking queries for the watch trigger
// (source.Watcher). It talks to Consul with net/http only.
//
// Objects are KV keys: Fetch("config.json") reads <prefix>config.json. The
// ETag of an object is its ModifyIndex (X-Consul-Index of a single-key read),
// so an unchanged key reports changed == false.
//
// Consul limits a KV value to 512 KiB by default (kv_max_value_size), so
// lists larger than that must be published elsewhere and referenced with a
// per-list "source" override in the manifest.
package consulsrc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
)

// Defaults and limits.
const (
	// DefaultMaxBytes caps a single value, as for the other sources.
	DefaultMaxBytes = 256 << 20
	// DefaultKVMaxValueSize is Consul's default kv_max_value_size.
	DefaultKVMaxValueSize = 512 << 10
	// DefaultWatchWait is the blocking query wait when the context has no
	// deadline.
	DefaultWatchWait = 5 * time.Minute
	// MaxWatchWait is the longest wait Consul honours.
	MaxWatchWait = 10 * time.Minute
	// minWatchWait is the shortest wait sent to Consul.
	minWatchWait = time.Second
)

// Standard Consul environment variables (as used by the consul CLI).
const (
	EnvToken     = "CONSUL_HTTP_TOKEN"
	EnvTokenFile = "CONSUL_HTTP_TOKEN_FILE"
	EnvCACert    = "CONSUL_CACERT"
)

// OversizeHint is appended to errors about values over Consul's size limit.
const OversizeHint = "Consul KV values are limited to 512 KiB by default (kv_max_value_size); " +
	"publish large lists to http(s):// or s3:// and reference them with a per-list \"source\" override in the manifest"

// ErrTooLarge is returned when a response is larger than allowed.
var ErrTooLarge = errors.New("response too large")

// Options configures a Source.
type Options struct {
	// Datacenter is sent as ?dc= when set.
	Datacenter string
	// TokenFile holds the ACL token; re-read on every request. Wins over Token.
	TokenFile string
	// Token is the ACL token itself (from CONSUL_HTTP_TOKEN; never from the
	// agent config file).
	Token string
	// CAFile is a PEM bundle used as the roots for HTTPS.
	CAFile string
	// Timeout bounds one Fetch (not a blocking Watch). Default 30s.
	Timeout time.Duration
	// MaxBytes caps a single value. Default 256 MiB.
	MaxBytes int64
	// UserAgent. Default "nfsync".
	UserAgent string
	// Transport optionally replaces the HTTP transport (tests).
	Transport http.RoundTripper
}

// FromEnv fills unset token and CA settings from the standard Consul
// environment variables: TokenFile from CONSUL_HTTP_TOKEN_FILE, Token from
// CONSUL_HTTP_TOKEN, CAFile from CONSUL_CACERT. getenv is usually
// os.Getenv.
func (o *Options) FromEnv(getenv func(string) string) {
	if o.TokenFile == "" {
		o.TokenFile = strings.TrimSpace(getenv(EnvTokenFile))
	}
	if o.Token == "" {
		o.Token = strings.TrimSpace(getenv(EnvToken))
	}
	if o.CAFile == "" {
		o.CAFile = strings.TrimSpace(getenv(EnvCACert))
	}
}

// Client is a minimal Consul KV client shared by the source and the
// publish uploader.
type Client struct {
	base      *url.URL // scheme://host:port
	prefix    string   // "" or ends in "/"
	dc        string
	tokenFile string
	token     string
	ua        string
	timeout   time.Duration
	maxBytes  int64
	hc        *http.Client // no client timeout; requests use context deadlines
}

// NewClient parses rawURL ("consul://host:port/prefix/" or
// "consul+https://...") and prepares the HTTP client. It does not contact
// Consul.
func NewClient(rawURL string, o Options) (*Client, error) {
	base, prefix, err := config.ParseConsulURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	if o.Datacenter != "" && !validDC(o.Datacenter) {
		return nil, fmt.Errorf("source: invalid consul datacenter %q", o.Datacenter)
	}
	c := &Client{base: u, prefix: prefix, dc: o.Datacenter, tokenFile: o.TokenFile, token: o.Token,
		ua: o.UserAgent, timeout: o.Timeout, maxBytes: o.MaxBytes}
	if c.ua == "" {
		c.ua = "nfsync"
	}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	if c.maxBytes <= 0 {
		c.maxBytes = DefaultMaxBytes
	}
	rt := o.Transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		if u.Scheme == "https" && o.CAFile != "" {
			pem, err := os.ReadFile(o.CAFile)
			if err != nil {
				return nil, fmt.Errorf("source: consul CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("source: consul CA file %s: no PEM certificates", o.CAFile)
			}
			t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		rt = t
	}
	// Never follow redirects: the ACL token is a custom header, which
	// net/http forwards to whatever host a redirect names (it only strips
	// Authorization and cookies), and Consul's KV and txn endpoints do not
	// redirect. A 3xx is reported as an unexpected status.
	c.hc = &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

func validDC(dc string) bool {
	for _, r := range dc {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return dc != ""
}

// Location is the URL form of the base location (consul://host:port/prefix/).
func (c *Client) Location() string {
	scheme := config.ConsulScheme
	if c.base.Scheme == "https" {
		scheme = config.ConsulHTTPSScheme
	}
	return scheme + "://" + c.base.Host + "/" + c.prefix
}

// Timeout is the per-request timeout for non-blocking requests.
func (c *Client) Timeout() time.Duration { return c.timeout }

// Prefix returns the key prefix ("" or ending in "/").
func (c *Client) Prefix() string { return c.prefix }

// Key returns the KV key of a relative object path.
func (c *Client) Key(p string) (string, error) {
	rel, err := file.CleanRel(p)
	if err != nil {
		return "", err
	}
	return c.prefix + rel, nil
}

// Response is the result of a KV request.
type Response struct {
	Status int
	// Index is X-Consul-Index (0 if absent).
	Index uint64
	Body  []byte
}

// Do sends a request to path (e.g. "/v1/kv/<key>") with query parameters q
// (dc is added), the ACL token, and an optional body, and reads up to
// maxBody bytes of the response (an error if there are more).
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, body []byte, maxBody int64) (*Response, error) {
	if q == nil {
		q = url.Values{}
	}
	if c.dc != "" {
		q.Set("dc", c.dc)
	}
	u := *c.base
	u.Path = path
	u.RawQuery = q.Encode() // Consul only checks flags like "raw" for presence
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	tok, err := c.Token()
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("X-Consul-Token", tok)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, u.Redacted(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, u.Redacted(), err)
	}
	if int64(len(data)) > maxBody {
		return nil, fmt.Errorf("%s %s: %w (%d bytes)", method, u.Redacted(), ErrTooLarge, maxBody)
	}
	out := &Response{Status: resp.StatusCode, Body: data}
	if h := resp.Header.Get("X-Consul-Index"); h != "" {
		out.Index, _ = strconv.ParseUint(h, 10, 64)
	}
	return out, nil
}

// Token returns the ACL token: the token file (re-read every time, so it
// can be rotated) if set, else the token. "" means anonymous.
func (c *Client) Token() (string, error) {
	if c.tokenFile == "" {
		return c.token, nil
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("consul token file: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("consul token file %s is empty", c.tokenFile)
	}
	return t, nil
}

// StatusError turns an unexpected status into an error naming key; 403 and
// 413 get hints.
func StatusError(method, key string, r *Response) error {
	msg := sanitize(r.Body, 200)
	switch r.Status {
	case http.StatusForbidden:
		return fmt.Errorf("consul %s %s: permission denied (HTTP 403: %s); check the ACL token (token_file, %s or %s) and its key_prefix policy",
			method, key, msg, EnvTokenFile, EnvToken)
	case http.StatusRequestEntityTooLarge:
		return fmt.Errorf("consul %s %s: value too large (HTTP 413: %s). %s", method, key, msg, OversizeHint)
	}
	if msg != "" {
		return fmt.Errorf("consul %s %s: HTTP %d: %s", method, key, r.Status, msg)
	}
	return fmt.Errorf("consul %s %s: HTTP %d", method, key, r.Status)
}

// sanitize renders an untrusted response body for an error message: at
// most max bytes, invalid UTF-8 and control characters (newlines included)
// replaced, so a server cannot forge log lines or terminal escapes.
func sanitize(body []byte, max int) string {
	s := strings.TrimSpace(string(body))
	cut := len(s) > max
	if cut {
		s = s[:max]
	}
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if cut {
		s += "..."
	}
	return s
}

// ---------------------------------------------------------------------------
// Source

// Source reads objects from Consul KV under a key prefix. It implements
// source.Source and source.Watcher.
type Source struct {
	c *Client
}

// New returns a Source for rawURL. It does not contact Consul.
func New(rawURL string, o Options) (*Source, error) {
	c, err := NewClient(rawURL, o)
	if err != nil {
		return nil, err
	}
	return &Source{c: c}, nil
}

// Client returns the underlying client.
func (s *Source) Client() *Client { return s.c }

// getKV reads key with Consul's default consistency and, if that fails with
// a server error (typically "No cluster leader"), once more with ?stale, so
// any server can answer while the cluster has no leader (issue #1). A stale
// value is safe here: the manifest is signature-checked and carries its own
// expiry and anti-rollback version, and list hashes are pinned by it. The
// stale retry happens only on failure, so a lagging follower is never read
// while the leader answers.
func (s *Source) getKV(ctx context.Context, key string, q url.Values, max int64) (*Response, error) {
	r, err := s.c.Do(ctx, http.MethodGet, "/v1/kv/"+key, q, nil, max)
	if err != nil || r.Status < 500 || ctx.Err() != nil {
		return r, err
	}
	q.Set("stale", "")
	if r2, err2 := s.c.Do(ctx, http.MethodGet, "/v1/kv/"+key, q, nil, max); err2 == nil {
		return r2, nil
	}
	return r, nil
}

// Fetch implements source.Source. The ETag is the key's ModifyIndex; when
// it equals lastETag the value is not returned (changed == false).
func (s *Source) Fetch(ctx context.Context, p, lastETag string) ([]byte, string, bool, error) {
	return s.FetchLimit(ctx, p, lastETag, 0)
}

// FetchLimit implements source.LimitedFetcher.
func (s *Source) FetchLimit(ctx context.Context, p, lastETag string, maxBytes int64) ([]byte, string, bool, error) {
	max := source.EffectiveLimit(s.c.maxBytes, maxBytes)
	key, err := s.c.Key(p)
	if err != nil {
		return nil, "", false, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.c.timeout)
	defer cancel()
	r, err := s.getKV(ctx, key, url.Values{"raw": {""}}, max)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, "", false, fmt.Errorf("source: %s exceeds %d bytes", key, max)
		}
		return nil, "", false, fmt.Errorf("source: %w", err)
	}
	switch r.Status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, key)
	default:
		return nil, "", false, fmt.Errorf("source: %w", StatusError("GET", key, r))
	}
	if r.Index == 0 {
		return nil, "", false, fmt.Errorf("source: consul GET %s: response has no X-Consul-Index", key)
	}
	etag := strconv.FormatUint(r.Index, 10)
	if lastETag != "" && etag == lastETag {
		return nil, etag, false, nil
	}
	return r.Body, etag, true, nil
}

// Watch implements source.Watcher with a Consul blocking query on the key
// of p. An empty or "0" lastIndex returns at once with the current index.
// Otherwise the query blocks until the key's index differs from lastIndex
// or the wait elapses; the wait is derived from ctx's deadline (so the
// answer arrives before it, allowing for Consul's wait/16 jitter), or
// DefaultWatchWait without one, at most 10 minutes.
//
// The returned index is the key's ModifyIndex, the same value Fetch
// returns as ETag. A missing key is not an error: its index is Consul's
// KV index, and the query wakes when the key is created. Following the
// Consul guidance on blocking queries, an index of 0 is treated as 1, and
// an index lower than lastIndex (e.g. after a snapshot restore) is a reset:
// it is returned as is, so the caller sees a change and the next query
// blocks on the new value, which is what re-reading with index 0 gives.
func (s *Source) Watch(ctx context.Context, p, lastIndex string) (string, error) {
	key, err := s.c.Key(p)
	if err != nil {
		return "", err
	}
	var last uint64
	if lastIndex != "" {
		if last, err = strconv.ParseUint(lastIndex, 10, 64); err != nil {
			last = 0 // not one of ours: read the current index
		}
	}
	q := url.Values{}
	if last > 0 {
		q.Set("index", strconv.FormatUint(last, 10))
		q.Set("wait", formatWait(WatchWait(ctx)))
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.c.timeout)
		defer cancel()
	}
	// Only the index matters; the body is the (small) manifest.
	r, err := s.getKV(ctx, key, q, DefaultKVMaxValueSize*4)
	if err != nil {
		return "", fmt.Errorf("watch: %w", err)
	}
	if r.Status != http.StatusOK && r.Status != http.StatusNotFound {
		return "", fmt.Errorf("watch: %w", StatusError("GET", key, r))
	}
	idx := r.Index
	if idx == 0 {
		if r.Status == http.StatusOK && lastIndex == "" {
			return "", errors.New("watch: consul response has no X-Consul-Index")
		}
		idx = 1
	}
	return strconv.FormatUint(idx, 10), nil
}

// WatchWait is the blocking query wait for ctx: 15/16 of the time left
// before its deadline minus one second (Consul adds up to wait/16 of
// jitter), between 1s and 10m; DefaultWatchWait without a deadline.
func WatchWait(ctx context.Context) time.Duration {
	dl, ok := ctx.Deadline()
	if !ok {
		return DefaultWatchWait
	}
	left := time.Until(dl)
	w := left - left/16 - time.Second
	return min(max(w, minWatchWait), MaxWatchWait)
}

func formatWait(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}

var (
	_ source.Source  = (*Source)(nil)
	_ source.Watcher = (*Source)(nil)
)
