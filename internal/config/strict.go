package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// This file implements strict decoding with JSON paths in every error.
//
// encoding/json's DisallowUnknownFields stops at the first unknown key and
// does not say where it is, matches keys case-insensitively, and silently
// keeps the last of duplicated keys. Instead, the document is first parsed
// into a small ordered tree (jnode), which is then walked against the Go
// struct types by reflection. The walk reports every unknown, duplicate,
// mis-typed or missing field with its path. Only when the walk is clean is
// the document decoded into the structs with encoding/json.

const maxDepth = 64

type jkind uint8

const (
	jObject jkind = iota
	jArray
	jString
	jNumber
	jBool
	jNull
)

func (k jkind) String() string {
	return [...]string{"an object", "an array", "a string", "a number", "a boolean", "null"}[k]
}

type jnode struct {
	kind  jkind
	keys  []string // object keys, in document order
	vals  []*jnode // object values, parallel to keys
	items []*jnode // array items
	str   string
	num   json.Number
}

// parseTree parses a single JSON document. Syntax errors carry line:column.
func parseTree(data []byte) (*jnode, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	n, err := parseValue(dec, 0)
	if err != nil {
		return nil, syntaxError(data, dec, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: unexpected data after the top-level value", lineCol(data, dec.InputOffset()))
	}
	return n, nil
}

func parseValue(dec *json.Decoder, depth int) (*jnode, error) {
	if depth > maxDepth {
		return nil, errors.New("document nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			n := &jnode{kind: jObject}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("object key must be a string")
				}
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.vals = append(n.vals, val)
			}
			if _, err := dec.Token(); err != nil { // '}'
				return nil, err
			}
			return n, nil
		case '[':
			n := &jnode{kind: jArray}
			for dec.More() {
				item, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, item)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return nil, err
			}
			return n, nil
		}
		return nil, fmt.Errorf("unexpected %q", rune(v))
	case string:
		return &jnode{kind: jString, str: v}, nil
	case json.Number:
		return &jnode{kind: jNumber, num: v}, nil
	case bool:
		return &jnode{kind: jBool}, nil
	case nil:
		return &jnode{kind: jNull}, nil
	}
	return nil, fmt.Errorf("unexpected token %v", tok)
}

func syntaxError(data []byte, dec *json.Decoder, err error) error {
	off := dec.InputOffset()
	var se *json.SyntaxError
	if errors.As(err, &se) {
		off = se.Offset
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%s: invalid JSON: unexpected end of input", lineCol(data, int64(len(data))))
	}
	return fmt.Errorf("%s: invalid JSON: %v", lineCol(data, off), err)
}

// lineCol renders a byte offset as "line L, column C" (both 1-based).
func lineCol(data []byte, off int64) string {
	if off > int64(len(data)) {
		off = int64(len(data))
	}
	line, col := 1, 1
	for _, c := range data[:off] {
		if c == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return fmt.Sprintf("line %d, column %d", line, col)
}

// field returns the value for key in an object node, or nil.
func (n *jnode) field(key string) *jnode {
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Walk against Go types
// ---------------------------------------------------------------------------

var (
	durationType  = reflect.TypeFor[Duration]()
	portRangeType = reflect.TypeFor[PortRange]()
	timeType      = reflect.TypeFor[time.Time]()

	reflectTypeOfManifest = reflect.TypeFor[Manifest]()
	reflectTypeOfAgent    = reflect.TypeFor[AgentConfig]()
)

// walker checks a jnode tree against a Go type.
type walker struct {
	errs Errors
	// skipKeys are object keys that are reported by another check and must
	// not also be reported as unknown (manifest local-only keys).
	skipKeys map[string]bool
	// partial lists struct types whose required fields are not enforced,
	// because the value may be completed by another layer (agent config).
	partial map[reflect.Type]bool
	// removed maps struct types to keys that were removed from them, with
	// the message to report instead of "unknown field".
	removed map[reflect.Type]map[string]string
}

func (w *walker) walk(n *jnode, t reflect.Type, path string) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if n.kind == jNull {
		w.errs.add(path, "must not be null", nil)
		return
	}
	switch t {
	case durationType:
		if !w.expect(n, jString, path, "a duration string such as \"30s\" or \"24h\"") {
			return
		}
		var d Duration
		b, _ := json.Marshal(n.str)
		if err := d.UnmarshalJSON(b); err != nil {
			w.errs.add(path, err.Error(), nil)
		}
		return
	case portRangeType:
		if n.kind != jNumber && n.kind != jString {
			w.errs.addf(path, nil, "must be a port number or a \"from-to\" string, got %s", n.kind)
			return
		}
		s := n.str
		if n.kind == jNumber {
			s = n.num.String()
		}
		if _, err := ParsePortRange(s); err != nil {
			w.errs.add(path, err.Error(), nil)
		}
		return
	case timeType:
		if !w.expect(n, jString, path, "an RFC 3339 timestamp") {
			return
		}
		if _, err := time.Parse(time.RFC3339, n.str); err != nil {
			w.errs.addf(path, nil, "invalid RFC 3339 timestamp %q", n.str)
		}
		return
	}

	switch t.Kind() {
	case reflect.Struct:
		w.walkStruct(n, t, path)
	case reflect.Map:
		if !w.expect(n, jObject, path, "an object") {
			return
		}
		seen := map[string]bool{}
		for i, k := range n.keys {
			p := joinKey(path, k)
			if seen[k] {
				w.errs.add(p, "duplicate key", nil)
				continue
			}
			seen[k] = true
			if w.skipKeys[k] {
				continue
			}
			w.walk(n.vals[i], t.Elem(), p)
		}
	case reflect.Slice:
		if !w.expect(n, jArray, path, "an array") {
			return
		}
		for i, item := range n.items {
			w.walk(item, t.Elem(), joinIndex(path, i))
		}
	case reflect.String:
		w.expect(n, jString, path, "a string")
	case reflect.Bool:
		w.expect(n, jBool, path, "a boolean (true or false)")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if !w.expect(n, jNumber, path, "an integer") {
			return
		}
		if _, err := strconv.ParseInt(n.num.String(), 10, t.Bits()); err != nil {
			w.errs.addf(path, nil, "must be an integer, got %s", n.num)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if !w.expect(n, jNumber, path, "a non-negative integer") {
			return
		}
		if _, err := strconv.ParseUint(n.num.String(), 10, t.Bits()); err != nil {
			w.errs.addf(path, nil, "must be a non-negative integer, got %s", n.num)
		}
	default:
		// Not reachable for the types in types.go.
		w.errs.addf(path, nil, "unsupported Go type %s", t)
	}
}

func (w *walker) expect(n *jnode, k jkind, path, want string) bool {
	if n.kind != k {
		w.errs.addf(path, nil, "must be %s, got %s", want, n.kind)
		return false
	}
	return true
}

type fieldInfo struct {
	name     string
	typ      reflect.Type
	required bool
}

// structFields lists the JSON fields of a struct type. A field without
// ",omitempty" is required; this mirrors invopop/jsonschema, so the
// generated schema and the parser agree.
func structFields(t reflect.Type) []fieldInfo {
	var out []fieldInfo
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		out = append(out, fieldInfo{
			name:     name,
			typ:      f.Type,
			required: !strings.Contains(","+opts+",", ",omitempty,"),
		})
	}
	return out
}

func (w *walker) walkStruct(n *jnode, t reflect.Type, path string) {
	if !w.expect(n, jObject, path, "an object") {
		return
	}
	fields := structFields(t)
	byName := make(map[string]fieldInfo, len(fields))
	for _, f := range fields {
		byName[f.name] = f
	}
	seen := map[string]bool{}
	for i, k := range n.keys {
		p := joinKey(path, k)
		if seen[k] {
			w.errs.add(p, "duplicate key", nil)
			continue
		}
		seen[k] = true
		if w.skipKeys[k] {
			continue
		}
		f, ok := byName[k]
		if msg, gone := w.removed[t][k]; !ok && gone {
			w.errs.add(p, msg, ErrRemoved)
			continue
		}
		if !ok {
			w.errs.add(p, unknownFieldMsg(k, fields), ErrUnknownField)
			continue
		}
		w.walk(n.vals[i], f.typ, p)
	}
	if w.partial[t] {
		return
	}
	for _, f := range fields {
		if f.required && !seen[f.name] {
			w.errs.add(joinKey(path, f.name), "required field missing", nil)
		}
	}
}

// unknownFieldMsg suggests a known field when the unknown one is a near miss
// ("modee" -> "mode"), which is the common case for typos and AI-generated
// configs.
func unknownFieldMsg(key string, fields []fieldInfo) string {
	best, bestD := "", 3
	for _, f := range fields {
		if d := editDistance(strings.ToLower(key), f.name); d < bestD && d <= len(f.name)/2 {
			best, bestD = f.name, d
		}
	}
	if best != "" {
		return fmt.Sprintf("unknown field (did you mean %q?)", best)
	}
	return "unknown field"
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// decodeStrict parses data, walks it against the type of v, and decodes it
// into v when the walk found no problems.
func decodeStrict(data []byte, v any, w *walker) error {
	root, err := parseTree(data)
	if err != nil {
		return err
	}
	w.walk(root, reflect.TypeOf(v).Elem(), "")
	if len(w.errs) > 0 {
		return w.errs
	}
	return unmarshalStrict(data, v)
}

func unmarshalStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// The walk should have caught everything; this is a backstop.
		return fmt.Errorf("decode: %w", err)
	}
	return nil
}
