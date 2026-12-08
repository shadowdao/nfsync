package config

import "fmt"

// StripJSONC converts JSONC (JSON with comments) to plain JSON by removing
// "//" line comments, "/* */" block comments and trailing commas before "}"
// or "]". It is string-aware: comment markers and commas inside string
// literals are preserved.
//
// Removed bytes are replaced with spaces (newlines are kept), so byte
// offsets and line:column positions in later JSON errors still point at the
// original source.
//
// JSONC is an authoring convenience for the offline tools (validate, build,
// compile). The agent consumes strict JSON only (decision D11).
func StripJSONC(data []byte) ([]byte, error) {
	out := make([]byte, len(data))
	copy(out, data)

	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}

	// Single pass. lastComma is the index of the most recent comma
	// outside a string that has only whitespace/comments after it so far.
	lastComma := -1
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case c == '"':
			j, err := skipString(out, i)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", lineCol(data, int64(i)), err)
			}
			i = j
			lastComma = -1
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			j := i
			for j < len(out) && out[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			j := i + 2
			for j+1 < len(out) && !(out[j] == '*' && out[j+1] == '/') {
				j++
			}
			if j+1 >= len(out) {
				return nil, fmt.Errorf("%s: unterminated /* comment", lineCol(data, int64(i)))
			}
			blank(i, j+2)
			i = j + 1
		case c == ',':
			lastComma = i
		case c == '}' || c == ']':
			if lastComma >= 0 {
				out[lastComma] = ' '
			}
			lastComma = -1
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			// whitespace keeps a pending comma pending
		default:
			lastComma = -1
		}
	}
	return out, nil
}

// skipString returns the index of the closing quote of the string literal
// starting at data[start] (which must be '"').
func skipString(data []byte, start int) (int, error) {
	for i := start + 1; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '"':
			return i, nil
		case '\n':
			return 0, fmt.Errorf("unterminated string")
		}
	}
	return 0, fmt.Errorf("unterminated string")
}
