package scrub

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// An object is a map of the event, or an object of JSON text. The rules read the two in one way.
type object interface {
	size() int
	has(key string) bool
	// all tells if the test is true for each value.
	all(test func(any) bool) bool
	// each puts the result of change in place of each value.
	each(change func(key string, value any) any)
	// rename gives a new name to each key that the function changes. No value goes away.
	rename(name func(key string) (string, bool))
}

// objectOf returns nil for a value that is not an object.
func objectOf(value any) object {
	switch value := value.(type) {
	case map[string]any:
		if value != nil {
			return goMap(value)
		}
	case *jsonObject:
		return value
	}
	return nil
}

// known returns the value with a type that the rules know. A list of texts and a map of texts are usual in Go. A
// type that the rules do not know becomes "[Filtered]".
func known(value any) any {
	switch value := value.(type) {
	case nil, bool, string, []any, map[string]any, *jsonObject, number:
		return value
	case []string:
		items := make([]any, len(value))
		for i, item := range value {
			items[i] = item
		}
		return items
	case []map[string]any:
		items := make([]any, len(value))
		for i, item := range value {
			items[i] = item
		}
		return items
	case map[string]string:
		values := make(map[string]any, len(value))
		for key, item := range value {
			values[key] = item
		}
		return values
	}
	if _, isNumber := numberOf(value); isNumber {
		return value
	}
	return filtered
}

// largeSize is the size of an object whose fields the rules read by their size. Then one large field does not
// use the limit of the small fields.
const largeSize = 10_000

// goMap is a map of the event. Its keys come in the order of the alphabet, so an event gives the same
// result each time.
type goMap map[string]any

func (m goMap) size() int { return len(m) }

func (m goMap) has(key string) bool {
	_, has := m[key]
	return has
}

func (m goMap) all(test func(any) bool) bool {
	for _, value := range m {
		if !test(value) {
			return false
		}
	}
	return true
}

func (m goMap) keys() []string { return slices.Sorted(maps.Keys(m)) }

func (m goMap) each(change func(string, any) any) {
	keys := m.keys()
	if sizeOf(map[string]any(m)) >= largeSize {
		sizes := make(map[string]int, len(m))
		for key, value := range m {
			sizes[key] = sizeOf(value)
		}
		slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(sizes[a], sizes[b]) })
	}
	for _, key := range keys {
		m[key] = change(key, m[key])
	}
}

func (m goMap) rename(name func(string) (string, bool)) {
	keys := m.keys()
	names := newNames(keys, name)
	if names == nil {
		return
	}
	values := make([]any, len(keys))
	for i, key := range keys {
		values[i] = m[key]
	}
	clear(m)
	for i := range keys {
		m[names[i]] = values[i]
	}
}

// newNames returns the new name of each key, or nil when no key changes. If two keys get the same
// name, the second one becomes "[Filtered] 2".
func newNames(keys []string, name func(string) (string, bool)) []string {
	var names []string
	used := map[string]bool{}
	isNew := make([]bool, len(keys))
	for i, key := range keys {
		changed, has := name(key)
		if !has {
			continue
		}
		if names == nil {
			names = slices.Clone(keys)
		}
		names[i], isNew[i] = changed, true
	}
	if names == nil {
		return nil
	}
	for i, key := range keys {
		if !isNew[i] {
			used[key] = true
		}
	}
	counts := map[string]int{}
	for i, base := range names {
		if !isNew[i] {
			continue
		}
		unique := base
		for used[unique] {
			counts[base] = max(counts[base], 1) + 1
			unique = base + " " + strconv.Itoa(counts[base])
		}
		used[unique] = true
		names[i] = unique
	}
	return names
}

// jsonObject is an object of JSON text. It keeps the order of its keys.
type jsonObject struct {
	keys   []string
	values []any
	// index has the place of each key. Only a large object needs it.
	index map[string]int
}

func (o *jsonObject) size() int { return len(o.keys) }

func (o *jsonObject) has(key string) bool { return o.find(key) >= 0 }

func (o *jsonObject) find(key string) int {
	if o.index != nil {
		if at, has := o.index[key]; has {
			return at
		}
		return -1
	}
	return slices.Index(o.keys, key)
}

// set adds a key. If the object has the key, the last value counts.
func (o *jsonObject) set(key string, value any) {
	if at := o.find(key); at >= 0 {
		o.values[at] = value
		return
	}
	if o.index == nil && len(o.keys) >= 16 {
		o.index = make(map[string]int, 2*len(o.keys))
		for at, key := range o.keys {
			o.index[key] = at
		}
	}
	if o.index != nil {
		o.index[key] = len(o.keys)
	}
	o.keys = append(o.keys, key)
	o.values = append(o.values, value)
}

func (o *jsonObject) all(test func(any) bool) bool {
	return !slices.ContainsFunc(o.values, func(value any) bool { return !test(value) })
}

func (o *jsonObject) each(change func(string, any) any) {
	for i, key := range o.keys {
		o.values[i] = change(key, o.values[i])
	}
}

func (o *jsonObject) rename(name func(string) (string, bool)) {
	if names := newNames(o.keys, name); names != nil {
		o.keys, o.index = names, nil
	}
}

// A number is a number of the event with its text in JSON.
type number struct {
	text    string
	isFloat bool
}

// isSmall tells if the number has a fraction, or is less than 1000.
func (n number) isSmall() bool { return n.isFloat || len(strings.TrimPrefix(n.text, "-")) < 4 }

// numberOf reads a number of the event. isNumber is false for another type.
func numberOf(value any) (n number, isNumber bool) {
	switch value := value.(type) {
	case json.Number:
		if n, isNumber = parseNumber(string(value)); !isNumber {
			return number{}, false
		}
		return n, true
	case number:
		return value, true
	case int:
		return number{text: strconv.Itoa(value)}, true
	case int8:
		return number{text: strconv.FormatInt(int64(value), 10)}, true
	case int16:
		return number{text: strconv.FormatInt(int64(value), 10)}, true
	case int32:
		return number{text: strconv.FormatInt(int64(value), 10)}, true
	case int64:
		return number{text: strconv.FormatInt(value, 10)}, true
	case uint:
		return number{text: strconv.FormatUint(uint64(value), 10)}, true
	case uint8:
		return number{text: strconv.FormatUint(uint64(value), 10)}, true
	case uint16:
		return number{text: strconv.FormatUint(uint64(value), 10)}, true
	case uint32:
		return number{text: strconv.FormatUint(uint64(value), 10)}, true
	case uint64:
		return number{text: strconv.FormatUint(value, 10)}, true
	case float32:
		return number{text: floatText(float64(value)), isFloat: true}, true
	case float64:
		return number{text: floatText(value), isFloat: true}, true
	}
	return number{}, false
}

// parseNumber reads a number of JSON text. A large number becomes a float, as on the server. A number
// that is too large for a float is not a number.
func parseNumber(text string) (number, bool) {
	if !isNumberText(text) {
		return number{}, false
	}
	if !strings.ContainsAny(text, ".eE") && text != "-0" {
		var err error
		if text[0] == '-' {
			_, err = strconv.ParseInt(text, 10, 64)
		} else {
			_, err = strconv.ParseUint(text, 10, 64)
		}
		if err == nil {
			return number{text: text}, true
		}
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return number{}, false
	}
	return number{text: floatText(value), isFloat: true}, true
}

// isNumberText tells if the text obeys the grammar of a number in JSON.
func isNumberText(text string) bool {
	text = strings.TrimPrefix(text, "-")
	whole := length(text, digits)
	if whole == 0 || (whole > 1 && text[0] == '0') {
		return false
	}
	text = text[whole:]
	if rest, has := strings.CutPrefix(text, "."); has {
		size := length(rest, digits)
		if size == 0 {
			return false
		}
		text = rest[size:]
	}
	if text == "" {
		return true
	}
	if text[0] != 'e' && text[0] != 'E' {
		return false
	}
	text = text[1:]
	if text != "" && (text[0] == '+' || text[0] == '-') {
		text = text[1:]
	}
	return areDigits(text)
}

// floatText writes a float as the server writes it: the shortest text that gives the same number.
func floatText(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return strconv.FormatFloat(value, 'g', -1, 64)
	}
	size := math.Abs(value)
	if size == 0 || (size >= 1e-5 && size < 1e16) {
		text := strconv.FormatFloat(value, 'f', -1, 64)
		if !strings.Contains(text, ".") {
			text += ".0"
		}
		return text
	}
	text := strconv.FormatFloat(value, 'e', -1, 64)
	// Go writes two digits for a short exponent: "1e-06".
	return strings.Replace(strings.Replace(text, "e-0", "e-", 1), "e+0", "e+", 1)
}

// maxJSONDepth is the number of objects and lists in each other that the decoder reads.
const maxJSONDepth = 127

// decodeJSON reads JSON text. An object is a *jsonObject, a list is a []any, and a number is a number.
// The second result is false when the text is not correct JSON.
func decodeJSON(text string) (any, bool) {
	d := decoder{text: text}
	value, isValid := d.value(0)
	d.space()
	return value, isValid && d.at == len(text)
}

type decoder struct {
	text string
	at   int
}

func (d *decoder) next() int { return byteAt(d.text, d.at) }

func (d *decoder) space() {
	for d.at < len(d.text) {
		switch d.text[d.at] {
		case ' ', '\t', '\n', '\r':
			d.at++
		default:
			return
		}
	}
}

func (d *decoder) word(word string, value any) (any, bool) {
	if !strings.HasPrefix(d.text[d.at:], word) {
		return nil, false
	}
	d.at += len(word)
	return value, true
}

func (d *decoder) value(depth int) (any, bool) {
	d.space()
	switch char := d.next(); char {
	case 'n':
		return d.word("null", nil)
	case 't':
		return d.word("true", true)
	case 'f':
		return d.word("false", false)
	case '"':
		return d.string()
	case '[', '{':
		if depth >= maxJSONDepth {
			return nil, false
		}
		d.at++
		if char == '[' {
			return d.list(depth + 1)
		}
		return d.object(depth + 1)
	}
	start := d.at
	d.at += length(d.text[start:], numberParts)
	return parseNumber(d.text[start:d.at])
}

var numberParts = setOf(digitChars + "+-.eE")

func (d *decoder) list(depth int) (any, bool) {
	items := []any{}
	d.space()
	if d.next() == ']' {
		d.at++
		return items, true
	}
	for {
		item, isValid := d.value(depth)
		if !isValid {
			return nil, false
		}
		items = append(items, item)
		d.space()
		end := d.next()
		d.at++
		if end == ']' {
			return items, true
		}
		if end != ',' {
			return nil, false
		}
	}
}

func (d *decoder) object(depth int) (any, bool) {
	object := &jsonObject{}
	d.space()
	if d.next() == '}' {
		d.at++
		return object, true
	}
	for {
		d.space()
		if d.next() != '"' {
			return nil, false
		}
		key, isValid := d.string()
		d.space()
		if !isValid || d.next() != ':' {
			return nil, false
		}
		d.at++
		value, isValid := d.value(depth)
		if !isValid {
			return nil, false
		}
		object.set(key.(string), value)
		d.space()
		end := d.next()
		d.at++
		if end == '}' {
			return object, true
		}
		if end != ',' {
			return nil, false
		}
	}
}

// decodeString reads one JSON string with its quotes.
func decodeString(text string) (string, bool) {
	if text == "" || text[0] != '"' {
		return "", false
	}
	d := decoder{text: text}
	value, isValid := d.string()
	if !isValid || d.at != len(text) {
		return "", false
	}
	return value.(string), true
}

func (d *decoder) string() (any, bool) {
	d.at++
	start := d.at
	var out []byte
	for d.at < len(d.text) {
		switch char := d.text[d.at]; {
		case char == '"':
			text := d.text[start:d.at]
			d.at++
			if out == nil {
				return text, true
			}
			return string(append(out, text...)), true
		case char < 0x20:
			return nil, false
		case char == '\\':
			out = append(out, d.text[start:d.at]...)
			value, isValid := d.escape()
			if !isValid {
				return nil, false
			}
			out = utf8.AppendRune(out, value)
			start = d.at
		default:
			d.at++
		}
	}
	return nil, false
}

// escape reads one escape. A half of a pair of UTF-16 is not a character.
func (d *decoder) escape() (rune, bool) {
	d.at += 2
	switch char := byteAt(d.text, d.at-1); char {
	case '"', '\\', '/':
		return rune(char), true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'u':
		first, isValid := d.hex()
		if !isValid || !utf16.IsSurrogate(first) {
			return first, isValid
		}
		if !strings.HasPrefix(d.text[d.at:], `\u`) {
			return 0, false
		}
		d.at += 2
		second, isValid := d.hex()
		pair := utf16.DecodeRune(first, second)
		return pair, isValid && pair != utf8.RuneError
	}
	return 0, false
}

func (d *decoder) hex() (rune, bool) {
	if d.at+4 > len(d.text) || !all(d.text[d.at:d.at+4], hexes) {
		return 0, false
	}
	value, err := strconv.ParseUint(d.text[d.at:d.at+4], 16, 32)
	d.at += 4
	return rune(value), err == nil
}

// encodeJSON writes a value of decodeJSON with no white space.
func encodeJSON(value any) string { return string(appendJSON(nil, value)) }

func appendJSON(out []byte, value any) []byte {
	switch value := value.(type) {
	case nil:
		return append(out, "null"...)
	case bool:
		return strconv.AppendBool(out, value)
	case string:
		return appendString(out, value)
	case number:
		return append(out, value.text...)
	case []any:
		out = append(out, '[')
		for i, item := range value {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendJSON(out, item)
		}
		return append(out, ']')
	case *jsonObject:
		out = append(out, '{')
		for i, key := range value.keys {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(appendString(out, key), ':')
			out = appendJSON(out, value.values[i])
		}
		return append(out, '}')
	}
	// No other type comes from the decoder.
	return appendString(out, filtered)
}

const hexDigits = "0123456789abcdef"

func appendString(out []byte, text string) []byte {
	out = append(out, '"')
	start := 0
	for i := range len(text) {
		char := text[i]
		if char >= 0x20 && char != '"' && char != '\\' {
			continue
		}
		out = append(out, text[start:i]...)
		start = i + 1
		switch char {
		case '"', '\\':
			out = append(out, '\\', char)
		case '\b':
			out = append(out, `\b`...)
		case '\f':
			out = append(out, `\f`...)
		case '\n':
			out = append(out, `\n`...)
		case '\r':
			out = append(out, `\r`...)
		case '\t':
			out = append(out, `\t`...)
		default:
			out = append(out, '\\', 'u', '0', '0', hexDigits[char>>4], hexDigits[char&15])
		}
	}
	return append(append(out, text[start:]...), '"')
}
