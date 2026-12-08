package config

import "reflect"

// DecodeStrictJSONC decodes a JSONC document (comments and trailing commas
// allowed) into v, a non-nil pointer to a struct, with the same strict rules
// as ParseManifest: no unknown or duplicate keys at any depth, correct
// types, and every field without ",omitempty" in its json tag present. All
// problems are reported together with their JSON path (an Errors value, or
// a syntax error with line and column).
//
// It is meant for other offline documents built from the types in this
// package, such as the `nfsync build` project file. The field types it
// understands are those used in types.go (strings, bools, integers,
// slices, maps with string keys, structs, Duration, PortRange, time.Time).
func DecodeStrictJSONC(data []byte, v any) error {
	if rv := reflect.ValueOf(v); rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return &FieldError{Msg: "DecodeStrictJSONC: v must be a non-nil pointer to a struct"}
	}
	clean, err := StripJSONC(data)
	if err != nil {
		return err
	}
	return decodeStrict(clean, v, &walker{})
}
