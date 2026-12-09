// Package source fetches the remote manifest, its signature and list files.
package source

import (
	"context"
	"errors"
	"fmt"
)

// ErrNotFound is returned when the requested object does not exist.
var ErrNotFound = errors.New("source: not found")

// Source fetches objects addressed by a path relative to the source's base
// location (e.g. "config.json", "config.json.sig", "lists/x.<sha>.txt").
//
// lastETag enables conditional fetches: when the object is unchanged, Fetch
// returns changed == false and no data. Sources without ETag support may
// always return changed == true.
type Source interface {
	Fetch(ctx context.Context, path, lastETag string) (data []byte, etag string, changed bool, err error)
}

// Watcher is implemented by sources that can wait for an object to change
// (Consul blocking queries; later e.g. HTTP long-poll). The watch trigger
// uses it to reconcile as soon as the manifest changes.
//
// Watch returns the object's current index. With an empty lastIndex it
// returns at once. Otherwise it blocks until the index differs from
// lastIndex or a server-side wait elapses (then it returns lastIndex), and
// returns no later than ctx's deadline; implementations derive their wait
// from it. Indexes are opaque, compared only for equality; spurious
// wake-ups returning lastIndex are allowed. The index of an object must
// equal the ETag Fetch reports for it, so a caller can tell whether the
// object is still the one it fetched last.
type Watcher interface {
	Watch(ctx context.Context, path, lastIndex string) (newIndex string, err error)
}

// LimitedFetcher is implemented by sources that can cap a single fetch
// below their configured per-object maximum. The agent uses it for objects
// it downloads before anything has verified them (the manifest and its
// signature), so a hostile source cannot make it buffer the full list-size
// limit for each.
type LimitedFetcher interface {
	// FetchLimit is Fetch with the object capped at maxBytes, or at the
	// source's own maximum if that is lower or maxBytes <= 0.
	FetchLimit(ctx context.Context, path, lastETag string, maxBytes int64) (data []byte, etag string, changed bool, err error)
}

// FetchMax fetches path from s, refusing objects larger than maxBytes. It
// uses s's LimitedFetcher if implemented (every source in this module
// does), so the limit holds while reading; otherwise the size is checked
// after a plain Fetch.
func FetchMax(ctx context.Context, s Source, path, lastETag string, maxBytes int64) ([]byte, string, bool, error) {
	if lf, ok := s.(LimitedFetcher); ok {
		return lf.FetchLimit(ctx, path, lastETag, maxBytes)
	}
	data, etag, changed, err := s.Fetch(ctx, path, lastETag)
	if err == nil && maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, "", false, fmt.Errorf("source: %s exceeds %d bytes", path, maxBytes)
	}
	return data, etag, changed, err
}

// EffectiveLimit returns the lower of a source's own per-object maximum and
// a caller's limit (ignored if <= 0).
func EffectiveLimit(own, limit int64) int64 {
	if limit > 0 && limit < own {
		return limit
	}
	return own
}
