// Package seallinkauth signs and verifies seallink-auth-challenge/1 objects
// with a dedicated mac-keyvault auth key (seallink-spec SPEC-01, SPEC-03 §2
// and §5). This file holds the strict JSON reader and the restricted
// RFC 8785 (JCS) encoder the wire format depends on. encoding/json is not
// used to judge wire input: it accepts duplicate keys and silently replaces
// a lone surrogate escape with U+FFFD.
package seallinkauth

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxWireBytes is the registry max_bytes of seallink-auth-challenge/1.
	MaxWireBytes = 16384
	// MaxDepth is the deepest container nesting accepted; the outermost
	// object is depth 1.
	MaxDepth = 16
	// MaxSafeInteger is 2^53-1, the largest uint53.
	MaxSafeInteger = 1<<53 - 1
)

// JSONObject is a parsed or constructed JSON object. Values are
// *JSONObject, []any, string, uint64 or bool; null and every non-uint53
// number are refused by the reader.
type JSONObject struct {
	keys   []string
	values map[string]any
}

// NewJSONObject returns an empty object.
func NewJSONObject() *JSONObject { return &JSONObject{values: map[string]any{}} }

// Set adds or replaces a member; insertion order is kept for Keys only.
func (o *JSONObject) Set(key string, value any) {
	if _, ok := o.values[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

// Get returns a member.
func (o *JSONObject) Get(key string) (any, bool) {
	v, ok := o.values[key]
	return v, ok
}

// Keys returns the member names in source (or insertion) order.
func (o *JSONObject) Keys() []string { return append([]string(nil), o.keys...) }

// Len returns the number of members.
func (o *JSONObject) Len() int { return len(o.keys) }

// ErrJSON marks every rejection of the strict reader and the encoder.
var ErrJSON = errors.New("restricted JSON")

func jsonErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrJSON, fmt.Sprintf(format, args...))
}

// ParseWireObject reads a wire object: exactly the canonical restricted JCS
// bytes of a single object, so any whitespace, member order, escape form or
// number spelling other than the canonical one is refused.
func ParseWireObject(raw []byte) (*JSONObject, error) {
	obj, err := parseObject(raw, false)
	if err != nil {
		return nil, err
	}
	canonical, err := EncodeJCS(obj)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, raw) {
		return nil, jsonErrorf("input is not canonical restricted JCS (member order, escapes or spelling differ)")
	}
	return obj, nil
}

// ParseDraftObject reads a draft object: JSON whitespace between tokens is
// accepted; every other restriction of the wire reader applies.
func ParseDraftObject(raw []byte) (*JSONObject, error) {
	return parseObject(raw, true)
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func parseObject(raw []byte, pretty bool) (*JSONObject, error) {
	if len(raw) > MaxWireBytes {
		return nil, jsonErrorf("input is %d bytes, more than %d", len(raw), MaxWireBytes)
	}
	if bytes.HasPrefix(raw, utf8BOM) {
		return nil, jsonErrorf("input starts with a UTF-8 byte order mark")
	}
	if !utf8.Valid(raw) {
		return nil, jsonErrorf("input is not valid UTF-8")
	}
	p := &parser{data: raw, pretty: pretty}
	p.skipSpace()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, jsonErrorf("input must be a single JSON object")
	}
	value, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, jsonErrorf("trailing data at byte %d", p.pos)
	}
	return value.(*JSONObject), nil
}

type parser struct {
	data   []byte
	pos    int
	pretty bool
}

func (p *parser) skipSpace() {
	if !p.pretty {
		return
	}
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) expect(c byte) error {
	if p.pos >= len(p.data) || p.data[p.pos] != c {
		return jsonErrorf("expected %q at byte %d", c, p.pos)
	}
	p.pos++
	return nil
}

func (p *parser) value(depth int) (any, error) {
	if p.pos >= len(p.data) {
		return nil, jsonErrorf("unexpected end of input")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		if depth+1 > MaxDepth {
			return nil, jsonErrorf("nesting deeper than %d", MaxDepth)
		}
		return p.object(depth + 1)
	case c == '[':
		if depth+1 > MaxDepth {
			return nil, jsonErrorf("nesting deeper than %d", MaxDepth)
		}
		return p.array(depth + 1)
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return nil, jsonErrorf("null is not allowed (byte %d)", p.pos)
	case c == '-':
		return nil, jsonErrorf("negative numbers are not allowed (byte %d)", p.pos)
	case c >= '0' && c <= '9':
		return p.number()
	default:
		return nil, jsonErrorf("unexpected %q at byte %d", c, p.pos)
	}
}

func (p *parser) literal(word string, value bool) (any, error) {
	if !bytes.HasPrefix(p.data[p.pos:], []byte(word)) {
		return nil, jsonErrorf("invalid literal at byte %d", p.pos)
	}
	p.pos += len(word)
	return value, nil
}

func (p *parser) number() (any, error) {
	start := p.pos
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return nil, jsonErrorf("leading zero at byte %d", start)
		}
	} else {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '.', 'e', 'E':
			return nil, jsonErrorf("only integers are allowed (byte %d)", start)
		}
	}
	n, err := strconv.ParseUint(string(p.data[start:p.pos]), 10, 64)
	if err != nil || n > MaxSafeInteger {
		return nil, jsonErrorf("integer at byte %d exceeds 2^53-1", start)
	}
	return n, nil
}

// forbiddenRune reports the code points the restricted profile refuses
// inside any string: C0 controls (LF included), DEL and C1 controls.
func forbiddenRune(r rune) bool {
	return r < 0x20 || (r >= 0x7F && r <= 0x9F)
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, jsonErrorf("short \\u escape at byte %d", p.pos)
	}
	n, err := strconv.ParseUint(string(p.data[p.pos:p.pos+4]), 16, 32)
	if err != nil {
		return 0, jsonErrorf("invalid \\u escape at byte %d", p.pos)
	}
	p.pos += 4
	return rune(n), nil
}

func (p *parser) str() (string, error) {
	start := p.pos
	p.pos++ // opening quote
	var out []byte
	for {
		if p.pos >= len(p.data) {
			return "", jsonErrorf("unterminated string at byte %d", start)
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c == '\\':
			p.pos++
			if p.pos >= len(p.data) {
				return "", jsonErrorf("unterminated escape at byte %d", p.pos)
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out = append(out, esc)
			case 'u':
				r, err := p.hex4()
				if err != nil {
					return "", err
				}
				switch {
				case r >= 0xD800 && r <= 0xDBFF:
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", jsonErrorf("unpaired high surrogate at byte %d", p.pos)
					}
					p.pos += 2
					low, err := p.hex4()
					if err != nil {
						return "", err
					}
					if low < 0xDC00 || low > 0xDFFF {
						return "", jsonErrorf("unpaired high surrogate at byte %d", p.pos)
					}
					r = utf16.DecodeRune(r, low)
				case r >= 0xDC00 && r <= 0xDFFF:
					return "", jsonErrorf("unpaired low surrogate at byte %d", p.pos)
				}
				if forbiddenRune(r) {
					return "", jsonErrorf("control character U+%04X at byte %d", r, p.pos)
				}
				out = utf8.AppendRune(out, r)
			default:
				// \b \f \n \r \t name control characters, all forbidden.
				return "", jsonErrorf("escape \\%c at byte %d is not allowed", esc, p.pos-2)
			}
		default:
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if forbiddenRune(r) {
				return "", jsonErrorf("control character U+%04X at byte %d", r, p.pos)
			}
			out = append(out, p.data[p.pos:p.pos+size]...)
			p.pos += size
		}
	}
}

func (p *parser) object(depth int) (any, error) {
	p.pos++ // '{'
	obj := NewJSONObject()
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, jsonErrorf("expected member name at byte %d", p.pos)
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := obj.values[key]; dup {
			return nil, jsonErrorf("duplicate member %q", key)
		}
		p.skipSpace()
		if err := p.expect(':'); err != nil {
			return nil, err
		}
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		obj.Set(key, value)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, jsonErrorf("unterminated object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, jsonErrorf("expected ',' or '}' at byte %d", p.pos)
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	p.pos++ // '['
	out := []any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, jsonErrorf("unterminated array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, jsonErrorf("expected ',' or ']' at byte %d", p.pos)
		}
	}
}

// EncodeJCS renders v as restricted RFC 8785 JCS: members sorted by UTF-16
// code units, no whitespace, strings as literal UTF-8 escaping only '"' and
// '\', integers in 0..2^53-1. A value outside the restricted profile (a
// control character, a negative or oversized integer, a nesting deeper
// than MaxDepth, an unsupported type) is refused instead of escaped.
// Accepted types: *JSONObject, map[string]any, []any, []string, string,
// bool and the integer types.
func EncodeJCS(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeValue(buf *bytes.Buffer, v any, depth int) error {
	switch typed := v.(type) {
	case *JSONObject:
		if typed == nil {
			return jsonErrorf("nil object")
		}
		return encodeMembers(buf, typed.keys, typed.values, depth+1)
	case map[string]any:
		if typed == nil {
			return jsonErrorf("nil object")
		}
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		return encodeMembers(buf, keys, typed, depth+1)
	case []any:
		return encodeArray(buf, len(typed), func(i int) any { return typed[i] }, depth+1)
	case []string:
		return encodeArray(buf, len(typed), func(i int) any { return typed[i] }, depth+1)
	case string:
		return encodeString(buf, typed)
	case bool:
		if typed {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case uint64:
		return encodeUint(buf, typed)
	case uint32:
		return encodeUint(buf, uint64(typed))
	case uint:
		return encodeUint(buf, uint64(typed))
	case int:
		return encodeInt(buf, int64(typed))
	case int64:
		return encodeInt(buf, typed)
	case int32:
		return encodeInt(buf, int64(typed))
	default:
		return jsonErrorf("unsupported value type %T", v)
	}
}

func encodeInt(buf *bytes.Buffer, n int64) error {
	if n < 0 {
		return jsonErrorf("negative integer %d", n)
	}
	return encodeUint(buf, uint64(n))
}

func encodeUint(buf *bytes.Buffer, n uint64) error {
	if n > MaxSafeInteger {
		return jsonErrorf("integer %d exceeds 2^53-1", n)
	}
	buf.WriteString(strconv.FormatUint(n, 10))
	return nil
}

func encodeArray(buf *bytes.Buffer, n int, at func(int) any, depth int) error {
	if depth > MaxDepth {
		return jsonErrorf("nesting deeper than %d", MaxDepth)
	}
	buf.WriteByte('[')
	for i := 0; i < n; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeValue(buf, at(i), depth); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func encodeMembers(buf *bytes.Buffer, keys []string, values map[string]any, depth int) error {
	if depth > MaxDepth {
		return jsonErrorf("nesting deeper than %d", MaxDepth)
	}
	sorted := append([]string(nil), keys...)
	sort.Slice(sorted, func(i, j int) bool { return lessUTF16(sorted[i], sorted[j]) })
	buf.WriteByte('{')
	for i, k := range sorted {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeString(buf, k); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := encodeValue(buf, values[k], depth); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// lessUTF16 orders member names by their UTF-16 code units (RFC 8785
// §3.2.3), which differs from UTF-8 byte order for astral code points
// against U+E000..U+FFFF.
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// ValidJCSString reports whether s is admissible in the restricted profile:
// valid UTF-8 (so no surrogate code points) without control characters.
func ValidJCSString(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if forbiddenRune(r) {
			return false
		}
	}
	return true
}

func encodeString(buf *bytes.Buffer, s string) error {
	if !ValidJCSString(s) {
		return jsonErrorf("string is not valid UTF-8 or carries a control character")
	}
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		default:
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
	return nil
}
