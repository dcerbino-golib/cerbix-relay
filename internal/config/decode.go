package config

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strconv"
	"unicode/utf8"
)

// Decode reads at most MaxBytes+1 bytes and returns a zero Config on any error.
// The caller owns r and is responsible for IO deadlines; Decode does not close it.
func Decode(r io.Reader) (Config, error) {
	if r == nil {
		return Config{}, fail("read", "$")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if len(data) > MaxBytes {
		return Config{}, fail("size", "$")
	}
	if err != nil {
		return Config{}, fail("read", "$")
	}
	if !strictUnicode(data) {
		return Config{}, fail("encoding", "$")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err = scan(dec, reflect.TypeOf(wireConfig{}), "$", 0); err != nil {
		return Config{}, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return Config{}, fail("trailing", "$")
	}
	var w wireConfig
	// scan has already enforced exact key spelling, duplicates, types, and null.
	if err = json.Unmarshal(data, &w); err != nil {
		return Config{}, fail("syntax", "$")
	}
	return normalize(w)
}

// scan uses the wire structs as its exact schema. Maps are local duplicate sets;
// no input-dependent map iteration determines diagnostics or the resulting Config.
func scan(d *json.Decoder, typ reflect.Type, path string, depth int) error {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	tok, err := d.Token()
	if err != nil {
		return fail("syntax", path)
	}
	if tok == nil {
		return fail("null", path)
	}
	switch typ.Kind() {
	case reflect.Struct:
		if tok != json.Delim('{') {
			return fail("type", path)
		}
		if depth >= MaxDepth {
			return fail("depth", path)
		}
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return fail("syntax", path)
			}
			name, ok := key.(string)
			if !ok {
				return fail("syntax", path)
			}
			if len(name) > maxKey {
				return fail("key_size", path)
			}
			if seen[name] {
				return fail("duplicate", path)
			}
			seen[name] = true
			var field reflect.Type
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				if f.Tag.Get("json") == name {
					field = f.Type
					break
				}
			}
			if field == nil {
				return fail("unknown", path)
			}
			if err = scan(d, field, path+"."+name, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return fail("syntax", path)
		}
	case reflect.Slice:
		if tok != json.Delim('[') {
			return fail("type", path)
		}
		if depth >= MaxDepth {
			return fail("depth", path)
		}
		count := 0
		for d.More() {
			if count >= 64 {
				return fail("items", path)
			}
			if err := scan(d, typ.Elem(), path+"["+strconv.Itoa(count)+"]", depth+1); err != nil {
				return err
			}
			count++
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return fail("syntax", path)
		}
	case reflect.String:
		s, ok := tok.(string)
		if !ok {
			return fail("type", path)
		}
		if len(s) > maxString {
			return fail("string_size", path)
		}
	case reflect.Bool:
		if _, ok := tok.(bool); !ok {
			return fail("type", path)
		}
	case reflect.Int64:
		n, ok := tok.(json.Number)
		if !ok {
			return fail("type", path)
		}
		if _, err := strconv.ParseInt(string(n), 10, 64); err != nil {
			return fail("integer", path)
		}
	default:
		panic("config: unsupported internal wire schema")
	}
	return nil
}

// encoding/json replaces invalid Unicode. Reject it before tokenization instead.
func strictUnicode(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		for i++; i < len(data); i++ {
			if data[i] == '"' {
				break
			}
			if data[i] != '\\' {
				continue
			}
			i++
			if i >= len(data) {
				return false
			}
			if data[i] != 'u' {
				continue
			}
			u, ok := hex4(data, i+1)
			if !ok {
				return false
			}
			i += 4
			if u >= 0xdc00 && u <= 0xdfff {
				return false
			}
			if u >= 0xd800 && u <= 0xdbff {
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				v, ok := hex4(data, i+3)
				if !ok || v < 0xdc00 || v > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}
func hex4(data []byte, start int) (uint16, bool) {
	if start+4 > len(data) {
		return 0, false
	}
	var n uint16
	for _, c := range data[start : start+4] {
		n <<= 4
		switch {
		case c >= '0' && c <= '9':
			n += uint16(c - '0')
		case c >= 'a' && c <= 'f':
			n += uint16(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			n += uint16(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return n, true
}
