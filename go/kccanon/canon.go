// SPDX-License-Identifier: EUPL-1.2

// Package kccanon is KeyClerk's byte-level formats in Go, rule for rule with the Python engine: canonical JSON
// (keyclerk/edge.py canonical and _parse), sealed objects (edge.seal and unseal) and the kc-relay-v1 envelope
// (keyclerk/relay.py). Standard library only. Shared by the Go lobby (cmd/keyclerk-lobby, decision 0036 answer Q3);
// the custodian's copy (cmd/keyclerk-custodian/canon.go) moves here in a later, separately tested step, since its image
// builds from its own folder. tests/conformance/lobby-crypto.json, written by tools/gen_lobby_conformance.py, holds the
// answers Python gives; this package's tests replay them.
package kccanon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// MaxSignedInt is keyclerk/edge.py MAX_SIGNED_INT: every language reads it exactly.
const MaxSignedInt = 1<<53 - 1

const maxDepth = 64

var decimalRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})$`)

// Object decodes raw as Python's json.loads would and requires that Encode(obj) == raw, exactly as edge._parse does.
func Object(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("the signed bytes are not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, fmt.Errorf("the signed bytes are not canonical: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the signed bytes are not canonical: trailing data")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("the signed bytes hold an object")
	}
	enc, err := Encode(obj)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc, raw) {
		return nil, errors.New("the signed bytes are not canonical")
	}
	return obj, nil
}

// decodeValue reads one JSON value: objects with no duplicate key, numbers only as whole numbers 0 to 2^53-1.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("nested too deep")
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("an object key is a string")
				}
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("the key %q twice", k)
				}
				if obj[k], err = decodeValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				x, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, x)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, errors.New("an unexpected delimiter")
	case json.Number:
		s := string(v)
		if !decimalRe.MatchString(s) {
			return nil, errors.New("a number is a whole number 0 to 2^53-1, no float, no sign, no leading zero")
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n > MaxSignedInt {
			return nil, errors.New("a signed integer is 0 to 2^53-1")
		}
		return n, nil
	case string, bool, nil:
		return v, nil
	}
	return nil, errors.New("an unexpected token")
}

// Encode writes Python's json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False). Integers may be
// int or int64 and must lie in 0 to 2^53-1, as edge._plain requires.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encode(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encode(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int:
		return encode(buf, int64(x))
	case int64:
		if x < 0 || x > MaxSignedInt {
			return fmt.Errorf("a signed integer is 0 to 2^53-1, not %d", x)
		}
		buf.WriteString(strconv.FormatInt(x, 10))
	case string:
		if !utf8.ValidString(x) {
			return errors.New("a string is valid UTF-8")
		}
		writeString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encode(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		arr := make([]any, len(x))
		for i, s := range x {
			arr[i] = s
		}
		return encode(buf, arr)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // byte order of valid UTF-8 is code-point order, as Python sorts
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, k)
			buf.WriteByte(':')
			if err := encode(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("not a JSON value: %T", v)
	}
	return nil
}

// writeString escapes as Python's json with ensure_ascii=False: the quote, the backslash, and control characters
// below 0x20 (\n \r \t \b \f by name, the rest as \u00xx), everything else as it is.
func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// KeysAre reports whether m has exactly the keys want.
func KeysAre(m map[string]any, want ...string) bool {
	if len(m) != len(want) {
		return false
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
