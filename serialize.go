package mothtrap

import (
	"context"
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"strconv"
	"time"
	"unicode/utf8"
)

// The budget of PROTOCOL.md, section 9.
const (
	maxDepth  = 5
	maxString = 1024
	maxKeys   = 100
	maxNodes  = 2500
	maxName   = 200
)

// serializer turns a value of the app into plain JSON values with limits. The result shares no
// memory with the value, so the app can change the value after the call.
//
// It reads the exported fields of a struct with reflection. A type with a LogValue, an Error or a
// String method gives its own text, so a type that hides a secret in its text stays hidden.
type serializer struct {
	calls                                *appCalls
	maxDepth, maxText, maxKeys, maxNodes int

	nodes int
	path  map[visit]struct{}
	// limit cuts a string. It is cutForScrub before the scrubber, and cut after it.
	limit func(string, int) string
}

// visit is a pointer on the path from the root to the current value.
type visit struct {
	pointer uintptr
	kind    reflect.Type
}

// serialize copies one value. The depth counts the objects, the lists and their values.
func serialize(value any, depth int, calls *appCalls) any {
	return serializeWith(value, depth, calls, cutForScrub)
}

func serializeWith(value any, depth int, calls *appCalls, limit func(string, int) string) any {
	s := newSerializer(depth, calls)
	s.limit = limit
	return s.value(value, 1)
}

func newSerializer(depth int, calls *appCalls) *serializer {
	return &serializer{
		calls: calls, path: map[visit]struct{}{}, limit: cutForScrub,
		maxDepth: depth, maxText: maxString, maxKeys: maxKeys, maxNodes: maxNodes,
	}
}

// serializeMap copies an object. A value that is not an object goes into the field "value".
func serializeMap(value any, depth int, calls *appCalls) map[string]any {
	return asObject(serialize(value, depth, calls))
}

func asObject(value any) map[string]any {
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{"value": value}
}

func (s *serializer) value(value any, depth int) (out any) {
	defer func() {
		if recover() != nil {
			out = opaque(reflect.TypeOf(value))
		}
	}()
	s.nodes++
	if s.nodes > s.maxNodes {
		return truncated
	}
	// The usual types need no reflection.
	switch typed := value.(type) {
	case nil:
		return nil
	case bool:
		return typed
	case string:
		return s.limit(typed, s.maxText)
	case int:
		return int64(typed)
	case int64:
		return typed
	case float64:
		return float(typed)
	case json.Number:
		return s.number(typed)
	case time.Time:
		return typed.Format(time.RFC3339Nano)
	case map[string]any:
		if typed == nil {
			return nil
		}
	}
	return s.reflected(reflect.ValueOf(value), depth)
}

func (s *serializer) number(number json.Number) any {
	if whole, err := strconv.ParseInt(string(number), 10, 64); err == nil {
		return whole
	}
	if real, err := strconv.ParseFloat(string(number), 64); err == nil {
		return float(real)
	}
	return s.limit(string(number), s.maxText)
}

// float gives a text for the values that JSON does not have.
func float(value float64) any {
	switch {
	case math.IsNaN(value):
		return "NaN"
	case math.IsInf(value, 1):
		return "Infinity"
	case math.IsInf(value, -1):
		return "-Infinity"
	}
	return value
}

func (s *serializer) reflected(value reflect.Value, depth int) any {
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan,
		reflect.UnsafePointer:
		if value.IsNil() {
			return nil
		}
	default:
	}
	if isPrivate(value.Type()) {
		return opaque(value.Type())
	}
	if text, ok := s.ownText(value, depth); ok {
		return text
	}
	switch value.Kind() {
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		// The server reads signed 64-bit numbers.
		if number := value.Uint(); number > math.MaxInt64 {
			return strconv.FormatUint(number, 10)
		}
		return int64(value.Uint())
	case reflect.Float32:
		// The text of a float32 has fewer digits than the same number as a float64.
		short, _ := strconv.ParseFloat(strconv.FormatFloat(value.Float(), 'g', -1, 32), 64)
		return float(short)
	case reflect.Float64:
		return float(value.Float())
	case reflect.Complex64, reflect.Complex128:
		return strconv.FormatComplex(value.Complex(), 'g', -1, 128)
	case reflect.String:
		return s.limit(value.String(), s.maxText)
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Array, reflect.Struct:
		return s.container(value, depth)
	default:
		return opaque(value.Type())
	}
}

// container reads a value that holds other values. It stops at the depth limit and at a cycle.
func (s *serializer) container(value reflect.Value, depth int) any {
	if value.Kind() == reflect.Interface {
		return s.child(value.Elem(), depth)
	}
	if value.Kind() == reflect.Pointer || value.Kind() == reflect.Map {
		key := visit{value.Pointer(), value.Type()}
		if _, found := s.path[key]; found {
			return "[Recursion]"
		}
		s.path[key] = struct{}{}
		defer delete(s.path, key)
	}
	if value.Kind() == reflect.Pointer {
		return s.child(value.Elem(), depth)
	}
	if value.Kind() == reflect.Slice || value.Kind() == reflect.Array {
		if value.Type().Elem().Kind() == reflect.Uint8 {
			return s.bytes(value)
		}
	}
	if depth > s.maxDepth {
		return truncated
	}
	switch value.Kind() {
	case reflect.Map:
		return s.mapping(value, depth)
	case reflect.Struct:
		out := map[string]any{}
		s.fields(value, depth, out)
		if len(out) == 0 && value.NumField() > 0 {
			return opaque(value.Type())
		}
		return out
	default:
		return s.list(value, depth)
	}
}

// child reads a value inside another one. An embedded struct of a private type gives a value
// that has no Interface().
func (s *serializer) child(value reflect.Value, depth int) any {
	if value.CanInterface() {
		return s.value(value.Interface(), depth)
	}
	return opaque(value.Type())
}

func (s *serializer) bytes(value reflect.Value) any {
	size := value.Len()
	most := min(size, (s.maxText+cutMargin)*utf8.UTFMax)
	data := make([]byte, most)
	reflect.Copy(reflect.ValueOf(data), value)
	if !utf8.Valid(data) && (most == size || !utf8.Valid(data[:most-utf8.UTFMax])) {
		return fmt.Sprintf("[%d bytes]", size)
	}
	return s.limit(string(data), s.maxText)
}

func (s *serializer) list(value reflect.Value, depth int) any {
	size := value.Len()
	out := make([]any, 0, min(size, s.maxKeys+1))
	for index := range min(size, s.maxKeys) {
		out = append(out, s.child(value.Index(index), depth+1))
	}
	if size > s.maxKeys {
		out = append(out, fmt.Sprintf("[%d more items]", size-s.maxKeys))
	}
	return out
}

func (s *serializer) mapping(value reflect.Value, depth int) any {
	out := make(map[string]any, min(value.Len(), s.maxKeys+1))
	count := 0
	for entries := value.MapRange(); entries.Next(); count++ {
		if count == s.maxKeys {
			out["..."] = fmt.Sprintf("[%d more keys]", value.Len()-count)
			break
		}
		name, ok := s.key(entries.Key())
		if !ok {
			// The scrubber filters a value by its key. With no name, the value stays out.
			out[truncated] = truncated
			continue
		}
		out[s.limit(name, maxName)] = s.child(entries.Value(), depth+1)
	}
	return out
}

func (s *serializer) key(key reflect.Value) (string, bool) {
	if key.Kind() == reflect.String {
		return key.String(), true
	}
	if key.CanInterface() {
		if text, ok := s.methodText(key.Interface()); ok {
			return text, text != truncated
		}
	}
	switch key.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return fmt.Sprint(key), true
	default:
		return "", false
	}
}

// fields adds the exported fields of a struct. A field with the tag json:"-" stays out, because
// the app hides it from its own output also.
func (s *serializer) fields(value reflect.Value, depth int, out map[string]any) {
	kind := value.Type()
	for index := range kind.NumField() {
		field := kind.Field(index)
		if field.Tag.Get("json") == "-" {
			continue
		}
		if !field.IsExported() {
			// The exported fields of an embedded private struct belong to the outer struct.
			if field.Anonymous && field.Type.Kind() == reflect.Struct {
				s.fields(value.Field(index), depth, out)
			}
			continue
		}
		if len(out) >= s.maxKeys {
			out["..."] = "[more fields]"
			return
		}
		out[field.Name] = s.child(value.Field(index), depth+1)
	}
}

// ownText gives the text that the type of the value makes itself.
func (s *serializer) ownText(value reflect.Value, depth int) (any, bool) {
	if !value.CanInterface() {
		return nil, false
	}
	given := value.Interface()
	if valuer, ok := given.(slog.LogValuer); ok {
		var resolved slog.Value
		if !s.calls.run(func() { resolved = slog.AnyValue(valuer).Resolve() }) {
			return s.failed(value.Type()), true
		}
		if _, same := resolved.Any().(slog.LogValuer); same {
			return opaque(value.Type()), true
		}
		return s.slogValue(resolved, depth), true
	}
	if err, ok := given.(error); ok {
		var text string
		if !s.calls.run(func() { text = err.Error() }) {
			return s.failed(value.Type()), true
		}
		return s.limit(typeName(value.Type())+": "+text, s.maxText), true
	}
	if text, ok := s.methodText(given); ok {
		return s.limit(text, s.maxText), true
	}
	return nil, false
}

// methodText calls String() or MarshalText().
func (s *serializer) methodText(value any) (string, bool) {
	var text string
	switch typed := value.(type) {
	case fmt.Stringer:
		if !s.calls.run(func() { text = typed.String() }) {
			return s.failed(reflect.TypeOf(value)), true
		}
	case encoding.TextMarshaler:
		var data []byte
		var err error
		if !s.calls.run(func() { data, err = typed.MarshalText() }) || err != nil {
			return s.failed(reflect.TypeOf(value)), true
		}
		text = string(data)
	default:
		return "", false
	}
	return text, true
}

// failed tells why a method of the app gave no text: no time was left, or it had a panic.
func (s *serializer) failed(kind reflect.Type) string {
	if s.calls.spent >= maxAppTime {
		return truncated
	}
	return opaque(kind)
}

func (s *serializer) slogValue(value slog.Value, depth int) any {
	if value.Kind() != slog.KindGroup {
		return s.value(value.Any(), depth)
	}
	if depth > s.maxDepth {
		return truncated
	}
	out := map[string]any{}
	s.attributes(value.Group(), depth, out)
	return out
}

// attributes adds the attributes of a log record. A group with no name adds its own attributes.
func (s *serializer) attributes(attributes []slog.Attr, depth int, out map[string]any) {
	for _, attribute := range attributes {
		if len(out) >= s.maxKeys {
			out["..."] = "[more attributes]"
			return
		}
		if attribute.Key == "" {
			if attribute.Value.Kind() == slog.KindGroup {
				s.attributes(attribute.Value.Group(), depth, out)
			}
			continue
		}
		out[s.limit(attribute.Key, maxName)] = s.slogValue(attribute.Value, depth+1)
	}
}

var contextType = reflect.TypeFor[context.Context]()

// privateTypes hold requests, connections and keys. Only their names go out.
var privateTypes = map[string]bool{
	"net/http.Request": true, "net/http.Response": true, "net/http.Client": true,
	"net/http.Server": true, "net/http.Transport": true, "net/http.Cookie": true,
	"crypto/tls.Config": true, "crypto/tls.Certificate": true, "database/sql.DB": true,
}

func isPrivate(kind reflect.Type) bool {
	if kind.Implements(contextType) {
		return true
	}
	if kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	return privateTypes[kind.PkgPath()+"."+kind.Name()]
}

func opaque(kind reflect.Type) string {
	if kind == nil {
		return "[nil]"
	}
	return "[" + typeName(kind) + "]"
}

func typeName(kind reflect.Type) string {
	return cut(kind.String(), maxName)
}

// clone copies a tree of plain values. The scrubber changes an event in place, and the values of
// a scope go into more than one event.
func clone(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMap(typed)
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = clone(item)
		}
		return out
	default:
		return value
	}
}

func cloneMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	out := make(map[string]any, len(value))
	for key, item := range value {
		out[key] = clone(item)
	}
	return out
}
