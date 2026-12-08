// Package source fetches the remote manifest, its signature and list files.
package source

import (
	"context"
	"errors"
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
