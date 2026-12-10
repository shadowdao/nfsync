// Package build implements the CI-side authoring commands of nfsync
// (spec section 10): building a release from a project directory, diffing
// two releases, and publishing a release to a source location (lists first,
// then the signature, then the manifest).
package build

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
)

// ProjectFile is the name of the project file inside a project directory.
const ProjectFile = "nfsync.project.json"

// DefaultExpiresIn is the manifest lifetime when the project sets no
// expires_in (decision D7: 7 days).
const DefaultExpiresIn = 7 * 24 * time.Hour

// Project is the authoring input of `nfsync build`: the parts of a manifest
// a person writes, with list contents referenced by file instead of hash.
// JSONC is accepted; parsing is strict (unknown keys are errors with their
// JSON path).
type Project struct {
	// Schema is an optional editor hint; it is ignored.
	Schema string `json:"$schema,omitempty"`
	// Environment is copied into the manifest (decision D5).
	Environment string `json:"environment"`
	// ExpiresIn is added to the build time to give the manifest's expires.
	// Default 168h (7 days).
	ExpiresIn *config.Duration `json:"expires_in,omitempty"`
	// Policies are copied into the manifest's filter.policies unchanged.
	Policies []config.Policy `json:"policies"`
	// Lists maps list names to their source files.
	Lists map[string]ProjectList `json:"lists"`
	// Proxy is copied into the manifest's proxy stanza unchanged (decision
	// D18); its listeners may use the lists above for filtering in the
	// built-in proxy.
	Proxy *config.Proxy `json:"proxy,omitempty"`
}

// ProjectList is one list of a project.
type ProjectList struct {
	// File is the list file, relative to the project directory (or absolute).
	File string `json:"file"`
	// Source, if set, is copied into the manifest's list reference: agents
	// fetch this list from <source>/<ref> instead of the main source.
	Source string `json:"source,omitempty"`
}

// Expiry returns the configured manifest lifetime, or DefaultExpiresIn.
func (p *Project) Expiry() time.Duration {
	if p.ExpiresIn != nil && p.ExpiresIn.Duration > 0 {
		return p.ExpiresIn.Duration
	}
	return DefaultExpiresIn
}

// ParseProject strictly decodes a project file (JSONC allowed) and checks
// the project-specific fields. Errors carry JSON paths. Manifest semantics
// (policy modes, ports, list references) are checked by Build through
// config.ValidateManifest.
func ParseProject(data []byte) (*Project, error) {
	var p Project
	if err := config.DecodeStrictJSONC(data, &p); err != nil {
		return nil, err
	}
	var errs config.Errors
	if p.ExpiresIn != nil && p.ExpiresIn.Duration <= 0 {
		errs = append(errs, &config.FieldError{Path: "expires_in", Msg: "must be a positive duration"})
	}
	for _, name := range sortedKeys(p.Lists) {
		l := p.Lists[name]
		lp := "lists." + name
		if strings.TrimSpace(l.File) == "" {
			errs = append(errs, &config.FieldError{Path: lp + ".file", Msg: "must not be empty"})
		}
		if l.Source != "" {
			if msg := checkListSource(l.Source); msg != "" {
				errs = append(errs, &config.FieldError{Path: lp + ".source", Msg: msg})
			}
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return &p, nil
}

// LoadProject reads and parses <dir>/nfsync.project.json. Errors are
// prefixed with the file path.
func LoadProject(dir string) (*Project, error) {
	path := filepath.Join(dir, ProjectFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := ParseProject(data)
	if err != nil {
		return nil, prefixErr(path, err)
	}
	return p, nil
}

// checkListSource applies the same rules the agent applies to a per-list
// source override (spec D12): http(s)://, s3://, an absolute path or
// file:///path.
func checkListSource(s string) string {
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		if err := config.ValidateHTTPBaseURL(s); err != nil {
			return err.Error()
		}
	case strings.HasPrefix(lower, "s3://"):
		if _, _, err := config.ParseS3URL(s); err != nil {
			return err.Error()
		}
	case strings.HasPrefix(lower, "file:///"):
	case strings.Contains(s, "://"):
		return "scheme must be http, https, s3 or file"
	case !filepath.IsAbs(s):
		return "a local list source must be an absolute path or file:/// URL"
	}
	return ""
}

// prefixErr prefixes the paths of config errors (or the message of other
// errors) with a location such as a file name.
func prefixErr(prefix string, err error) error {
	var fes config.Errors
	var fe *config.FieldError
	switch {
	case errors.As(err, &fes):
		out := make(config.Errors, len(fes))
		for i, e := range fes {
			out[i] = &config.FieldError{Path: joinLoc(prefix, e.Path), Msg: e.Msg, Err: e.Err}
		}
		return out
	case errors.As(err, &fe):
		return &config.FieldError{Path: joinLoc(prefix, fe.Path), Msg: fe.Msg, Err: fe.Err}
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func joinLoc(prefix, path string) string {
	if path == "" {
		return prefix
	}
	return prefix + ": " + path
}
