package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Sentinel errors. FieldError values wrap one of these where it applies, so
// callers can test with errors.Is on the error returned by any function in
// this package.
var (
	// ErrUnknownField: the document contains a key the schema does not define.
	ErrUnknownField = errors.New("unknown field")
	// ErrLocalOnly: a remote manifest tried to set a local-only guardrail
	// (safe list, fail-open permission, default inbound verdict, keys, ...).
	ErrLocalOnly = errors.New("remote config cannot modify local guardrails")
	// ErrSchemaVersion: manifest schema_version is outside 1..SchemaVersion.
	ErrSchemaVersion = errors.New("unsupported schema_version")
	// ErrNotImplemented: a recognised but not yet implemented option
	// (mode "proxy", backend "iptables", ...).
	ErrNotImplemented = errors.New("not yet implemented")
	// ErrRemoved: a setting that existed in an earlier release and is now
	// rejected (the HAProxy settings of proxy mode).
	ErrRemoved = errors.New("setting removed")
)

// FieldError is one problem located at a JSON path such as
// "filter.policies[1].mode". For agent config loaded from the environment
// or flags, Path names the variable or flag instead.
type FieldError struct {
	Path string
	Msg  string
	// Err is an optional sentinel (ErrUnknownField, ErrLocalOnly, ...).
	Err error
}

func (e *FieldError) Error() string {
	if e.Path == "" {
		return e.Msg
	}
	return e.Path + ": " + e.Msg
}

// Unwrap returns the sentinel error, if any.
func (e *FieldError) Unwrap() error { return e.Err }

// Errors is a list of FieldErrors, reported together. Error() prints one
// per line. errors.Is / errors.As see every element.
type Errors []*FieldError

func (es Errors) Error() string {
	var b strings.Builder
	for i, e := range es {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(e.Error())
	}
	return b.String()
}

// Unwrap exposes the individual errors to errors.Is and errors.As.
func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

// err returns es as an error, or nil if it is empty.
func (es Errors) err() error {
	if len(es) == 0 {
		return nil
	}
	return es
}

func (es *Errors) add(path, msg string, sentinel error) {
	*es = append(*es, &FieldError{Path: path, Msg: msg, Err: sentinel})
}

func (es *Errors) addf(path string, sentinel error, format string, args ...any) {
	es.add(path, fmt.Sprintf(format, args...), sentinel)
}

var plainKey = regexp.MustCompile(`^[A-Za-z0-9_$-]+$`)

// joinKey appends an object key to a JSON path. Keys that are not plain
// identifiers are written as ["quoted"].
func joinKey(parent, key string) string {
	if !plainKey.MatchString(key) {
		return parent + "[" + strconv.Quote(key) + "]"
	}
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// joinIndex appends an array index to a JSON path.
func joinIndex(parent string, i int) string {
	return parent + "[" + strconv.Itoa(i) + "]"
}
