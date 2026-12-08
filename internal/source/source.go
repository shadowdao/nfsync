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
