// Package open builds source.Source implementations (file, http, s3, consul) from
// the agent's source configuration or from a per-list base URL override
// (config.ListRef.Source), and caches them so clients are created once.
package open

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/consulsrc"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/source/httpsrc"
	"github.com/shadowdao/nfsync/internal/source/s3src"
)

// Options are settings that do not come from the config.
type Options struct {
	// UserAgent for http sources (default "nfsync"); also the SDK app ID for
	// s3 sources.
	UserAgent string
	// MaxBytes caps a single object for every source. Default 256 MiB.
	MaxBytes int64
	// Getenv reads the standard Consul variables (CONSUL_HTTP_TOKEN, ...)
	// for consul sources. Default os.Getenv.
	Getenv func(string) string
}

func (o Options) getenv() func(string) string {
	if o.Getenv != nil {
		return o.Getenv
	}
	return os.Getenv
}

// Source opens the agent's main source described by cfg. An empty cfg.Type
// is inferred from cfg.URL as config.ApplyAgentDefaults does.
func Source(ctx context.Context, cfg config.SourceConfig, o Options) (source.Source, error) {
	typ := cfg.Type
	if typ == "" {
		typ = schemeType(cfg.URL)
	}
	switch typ {
	case config.SourceFile:
		dir, err := filePath(cfg.URL, false)
		if err != nil {
			return nil, err
		}
		return &file.Source{Base: dir, MaxBytes: o.MaxBytes}, nil
	case config.SourceHTTP:
		return httpsrc.New(cfg.URL, httpsrc.Options{Timeout: timeout(cfg), MaxBytes: o.MaxBytes, UserAgent: o.UserAgent})
	case config.SourceS3:
		return s3src.New(ctx, cfg.URL, s3src.Options{
			Region:    cfg.Region,
			Endpoint:  cfg.Endpoint,
			PathStyle: cfg.PathStyle,
			Profile:   cfg.Profile,
			Timeout:   timeout(cfg),
			MaxBytes:  o.MaxBytes,
			AppID:     appID(o.UserAgent),
		})
	case config.SourceConsul:
		co := consulsrc.Options{
			Datacenter: cfg.Consul.Datacenter,
			TokenFile:  cfg.Consul.TokenFile,
			CAFile:     cfg.Consul.CAFile,
			Timeout:    timeout(cfg),
			MaxBytes:   o.MaxBytes,
			UserAgent:  o.UserAgent,
		}
		co.FromEnv(o.getenv())
		return consulsrc.New(cfg.URL, co)
	default:
		return nil, fmt.Errorf("source: unsupported source type %q", typ)
	}
}

// Override opens a per-list source from a bare base URL (config.ListRef.Source),
// inheriting what makes sense from the agent's main source config base:
//
//   - the timeout, always;
//   - region, endpoint, path_style and profile for an s3:// override, only
//     when the main source is s3 too (a list in another bucket of the same
//     S3-compatible service). Otherwise the SDK defaults apply (AWS S3).
//
// Accepted forms: an absolute path or file:///path, http(s)://, s3://.
// consul:// is not: overrides exist for lists too large for the main
// source, and Consul KV is the most size-limited one.
// Lists are hash-pinned by the signed manifest, so an override cannot change
// what is applied, only where the bytes come from.
func Override(ctx context.Context, rawURL string, base config.SourceConfig, o Options) (source.Source, error) {
	typ := schemeType(rawURL)
	if typ == config.SourceConsul || typ == config.SourceFile && strings.Contains(rawURL, "://") && !strings.HasPrefix(strings.ToLower(rawURL), "file://") {
		return nil, fmt.Errorf("source: list source %q: scheme must be file, http, https or s3", rawURL)
	}
	cfg := config.SourceConfig{Type: typ, URL: rawURL, Timeout: base.Timeout}
	switch typ {
	case config.SourceFile:
		dir, err := filePath(rawURL, true)
		if err != nil {
			return nil, err
		}
		return &file.Source{Base: dir, MaxBytes: o.MaxBytes}, nil
	case config.SourceHTTP:
		if err := config.ValidateHTTPBaseURL(rawURL); err != nil {
			return nil, fmt.Errorf("source: list source: %w", err)
		}
	case config.SourceS3:
		if base.Type == config.SourceS3 {
			cfg.Region, cfg.Endpoint, cfg.PathStyle, cfg.Profile = base.Region, base.Endpoint, base.PathStyle, base.Profile
		}
	}
	return Source(ctx, cfg, o)
}

// Cache holds the main source and memoizes per-list override sources by
// their base URL, so SDK/HTTP clients are created once. It is safe for
// concurrent use.
type Cache struct {
	cfg  config.SourceConfig
	opts Options
	main source.Source

	mu        sync.Mutex
	overrides map[string]source.Source
}

// NewCache opens the main source.
func NewCache(ctx context.Context, cfg config.SourceConfig, o Options) (*Cache, error) {
	main, err := Source(ctx, cfg, o)
	if err != nil {
		return nil, err
	}
	return &Cache{cfg: cfg, opts: o, main: main, overrides: map[string]source.Source{}}, nil
}

// Main returns the agent's main source.
func (c *Cache) Main() source.Source { return c.main }

// For returns the source for a list's override base URL; "" means the main
// source. Opened overrides are cached; failures are not (they may be
// transient, e.g. instance metadata unavailable).
func (c *Cache) For(ctx context.Context, override string) (source.Source, error) {
	if override == "" {
		return c.main, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.overrides[override]; ok {
		return s, nil
	}
	s, err := Override(ctx, override, c.cfg, c.opts)
	if err != nil {
		return nil, err
	}
	c.overrides[override] = s
	return s, nil
}

func schemeType(u string) string {
	l := strings.ToLower(u)
	switch {
	case strings.HasPrefix(l, "http://"), strings.HasPrefix(l, "https://"):
		return config.SourceHTTP
	case strings.HasPrefix(l, "s3://"):
		return config.SourceS3
	case config.IsConsulURL(l):
		return config.SourceConsul
	default:
		return config.SourceFile
	}
}

// filePath turns a path or file:// URL into a directory. requireAbs rejects
// relative paths (used for overrides, which must not depend on the agent's
// working directory).
func filePath(raw string, requireAbs bool) (string, error) {
	p := raw
	if strings.HasPrefix(strings.ToLower(raw), "file://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("source: bad URL %q: %v", raw, err)
		}
		if (u.Host != "" && u.Host != "localhost") || u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("source: file URL %q must have the form file:///path", raw)
		}
		p = u.Path
	}
	if p == "" {
		return "", fmt.Errorf("source: empty file source path")
	}
	if requireAbs && !filepath.IsAbs(p) {
		return "", fmt.Errorf("source: list source %q must be an absolute path or file:/// URL", raw)
	}
	return p, nil
}

func timeout(cfg config.SourceConfig) time.Duration {
	if cfg.Timeout != nil && cfg.Timeout.Duration > 0 {
		return cfg.Timeout.Duration
	}
	return config.DefaultSourceTimeout
}

// appID turns "nfsync/1.2.3" into an SDK app ID ("nfsync-1.2.3"): the SDK
// app ID may not contain "/" or spaces.
func appID(ua string) string {
	if ua == "" {
		return "nfsync"
	}
	return strings.NewReplacer("/", "-", " ", "-").Replace(ua)
}
