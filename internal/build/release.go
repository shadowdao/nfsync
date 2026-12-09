package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/open"
)

// ManifestName and SignatureName are the file names of a release.
const (
	ManifestName  = "config.json"
	SignatureName = "config.json.sig"
)

// ErrNoRelease is returned by LoadRelease when the location has no
// config.json (for example before the first publish).
var ErrNoRelease = errors.New("no release found")

// SourceOptions are the settings used to read (and, for publish, write) a
// location: a release directory, file:// URL, http(s):// URL, s3:// URL or
// consul:// (consul+https://) URL. Region, Endpoint, PathStyle and Profile
// apply to s3 only, the Consul* fields to consul only; they mean the same as
// the agent's source settings.
type SourceOptions struct {
	Region    string
	Endpoint  string
	PathStyle bool
	Profile   string
	// Timeout per request. Default 30s.
	Timeout time.Duration
	// UserAgent for http and the S3 SDK app ID. Default "nfsync".
	UserAgent string
	// ConsulTokenFile, ConsulCAFile and ConsulDatacenter are
	// source.consul.token_file, ca_file and datacenter. The token may also
	// come from CONSUL_HTTP_TOKEN_FILE / CONSUL_HTTP_TOKEN.
	ConsulTokenFile  string
	ConsulCAFile     string
	ConsulDatacenter string
}

func (o SourceOptions) sourceConfig(url string) config.SourceConfig {
	// The type is set explicitly (not left to inference) so that s3 list
	// overrides inherit region/endpoint/path-style/profile, as on the agent.
	typ := config.SourceFile
	switch lower := strings.ToLower(url); {
	case strings.HasPrefix(lower, "s3://"):
		typ = config.SourceS3
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		typ = config.SourceHTTP
	case config.IsConsulURL(lower):
		typ = config.SourceConsul
	}
	cfg := config.SourceConfig{Type: typ, URL: url}
	if typ == config.SourceS3 {
		cfg.Region, cfg.Endpoint, cfg.PathStyle, cfg.Profile = o.Region, o.Endpoint, o.PathStyle, o.Profile
	}
	if typ == config.SourceConsul {
		cfg.Consul = config.ConsulSourceConfig{TokenFile: o.ConsulTokenFile, CAFile: o.ConsulCAFile, Datacenter: o.ConsulDatacenter}
	}
	if o.Timeout > 0 {
		cfg.Timeout = &config.Duration{Duration: o.Timeout}
	}
	return cfg
}

// Release is a published (or built) release read back through a source.
type Release struct {
	// Location is where it was read from.
	Location string
	// Manifest is the parsed config.json; Raw its exact bytes.
	Manifest *config.Manifest
	Raw      []byte
	// Lists holds the parsed content of every list the manifest references,
	// each verified against its sha256.
	Lists map[string]lists.List
}

// LoadRelease reads config.json from loc and every list it references,
// verifying each list's sha256. The signature is not checked (this is for
// comparisons, not enforcement). A list is looked up at <loc>/<ref> first
// and, if missing there and the list has a source override, at
// <source>/<ref>, so both a local build output directory and a published
// location work.
//
// A missing config.json returns an error wrapping ErrNoRelease.
func LoadRelease(ctx context.Context, loc string, o SourceOptions) (*Release, error) {
	ua := o.UserAgent
	if ua == "" {
		ua = "nfsync"
	}
	cfg := o.sourceConfig(loc)
	cache, err := open.NewCache(ctx, cfg, open.Options{UserAgent: ua})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", loc, err)
	}
	raw, _, _, err := source.FetchMax(ctx, cache.Main(), ManifestName, "", config.MaxManifestSize)
	if errors.Is(err, source.ErrNotFound) {
		return nil, fmt.Errorf("%s: %w (%s missing)", loc, ErrNoRelease, ManifestName)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", loc, err)
	}
	m, err := config.ParseManifestJSONC(raw)
	if err != nil {
		return nil, prefixErr(loc+"/"+ManifestName, err)
	}
	r := &Release{Location: loc, Manifest: m, Raw: raw, Lists: map[string]lists.List{}}
	if m.Filter == nil {
		return r, nil
	}
	for _, name := range sortedKeys(m.Filter.Lists) {
		ref := m.Filter.Lists[name]
		data, err := fetchList(ctx, cache, cfg.Type, ref)
		if err != nil {
			return nil, fmt.Errorf("%s: list %q: %w", loc, name, err)
		}
		if got := lists.SHA256Hex(data); got != ref.SHA256 {
			return nil, fmt.Errorf("%s: list %q (%s): sha256 %s does not match the manifest's %s", loc, name, ref.Ref, got, ref.SHA256)
		}
		l, _, err := lists.Parse(ref.Ref, bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", loc, err)
		}
		r.Lists[name] = l
	}
	return r, nil
}

// fetchList reads a list from the release location, or from its source
// override. The manifest of a remote release is not signature-checked here,
// so, as on the agent (D12), an override may name a local path only when
// the release itself is local: a remote document must not make CI read
// local files.
func fetchList(ctx context.Context, cache *open.Cache, mainType string, ref config.ListRef) ([]byte, error) {
	data, _, _, err := cache.Main().Fetch(ctx, ref.Ref, "")
	if err == nil || ref.Source == "" || !errors.Is(err, source.ErrNotFound) {
		return data, err
	}
	if lower := strings.ToLower(ref.Source); mainType != config.SourceFile &&
		(strings.HasPrefix(lower, "file://") || !strings.Contains(lower, "://")) {
		return nil, fmt.Errorf("list source %q: local paths are only allowed when the release location is local", ref.Source)
	}
	src, oerr := cache.For(ctx, ref.Source)
	if oerr != nil {
		return nil, oerr
	}
	data, _, _, err = src.Fetch(ctx, ref.Ref, "")
	return data, err
}
