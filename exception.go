package mothtrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
)

const (
	maxExceptions = 10
	maxMessage    = 8192
	maxType       = 256
)

// mechanism tells how the SDK got an error.
type mechanism struct {
	kind      string
	isHandled bool
}

// link is an error of a chain, with the place where its parent has it.
type link struct {
	err     error
	source  string
	parent  int
	isGroup bool
}

// errorTree walks the linked errors depth first (PROTOCOL.md, section 10). It keeps the first 10
// errors, and it adds no error two times.
func errorTree(err error, calls *appCalls) []link {
	walk := errorWalk{calls: calls, seen: map[identity]struct{}{}}
	walk.visit(err, "", -1)
	return walk.links
}

type errorWalk struct {
	calls *appCalls
	links []link
	seen  map[identity]struct{}
}

func (w *errorWalk) visit(err error, source string, parent int) {
	if err == nil || len(w.links) >= maxExceptions {
		return
	}
	if id, ok := identify(err); ok {
		if _, found := w.seen[id]; found {
			return
		}
		w.seen[id] = struct{}{}
	}
	index := len(w.links)
	w.links = append(w.links, link{err: err, source: source, parent: parent})
	switch wrapper := err.(type) {
	case interface{ Unwrap() []error }:
		w.links[index].isGroup = true
		var members []error
		w.calls.run(func() { members = slices.Clone(wrapper.Unwrap()) })
		for position, member := range members {
			w.visit(member, fmt.Sprintf("errors[%d]", position), index)
		}
	case interface{ Unwrap() error }:
		var cause error
		w.calls.run(func() { cause = wrapper.Unwrap() })
		w.visit(cause, "unwrap", index)
	}
}

// identity is the pointer of an error. An error that is not a pointer has no identity.
type identity struct {
	kind    reflect.Type
	pointer uintptr
}

func identify(err error) (identity, bool) {
	value := reflect.ValueOf(err)
	// All the pointers to values with no size can be the same address.
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Type().Elem().Size() == 0 {
		return identity{}, false
	}
	return identity{value.Type(), value.Pointer()}, true
}

// namelessTypes are the types that say nothing about the error.
var namelessTypes = map[string]bool{
	"errors.errorString": true, "errors.joinError": true,
	"fmt.wrapError": true, "fmt.wrapErrors": true,
	"github.com/pkg/errors.fundamental": true, "github.com/pkg/errors.withMessage": true,
	"github.com/pkg/errors.withStack": true,
}

// runtimeTypes are the private types behind runtime.Error that say nothing.
var runtimeTypes = map[string]bool{
	"errorString": true, "plainError": true, "plainErrorString": true, "errorAddressString": true,
}

// describeType gives the type name of an error with no "*", and its package path.
func describeType(err error) (name, pkg string) {
	kind := reflect.TypeOf(err)
	for kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	name, pkg = kind.Name(), kind.PkgPath()
	if name == "" || namelessTypes[pkg+"."+name] {
		return "error", ""
	}
	if _, ok := err.(runtime.Error); ok && pkg == "runtime" && runtimeTypes[name] {
		return "runtime.Error", pkg
	}
	return name, pkg
}

const noMessage = "<the Error method of the error failed>"

func errorMessage(err error, calls *appCalls) string {
	if value := reflect.ValueOf(err); value.Kind() == reflect.Pointer && value.IsNil() {
		return "<nil>"
	}
	text := noMessage
	calls.run(func() { text = err.Error() })
	return text
}

// exceptions makes the exception list of the protocol. The stack is the stack of the capture
// call. The SDK uses it when no error of the chain brings a stack.
func (b *stackBuilder) exceptions(links []link, how mechanism, stack []frame, calls *appCalls) []any {
	own := make([][]frame, len(links))
	hasStack := false
	for index, item := range links {
		own[index] = stackOf(item.err, calls)
		hasStack = hasStack || len(own[index]) > 0
	}
	// The stack of a panic tells where the app stopped, so it wins over the stack of the error.
	if !hasStack || how.kind == mechanismPanic {
		own[0] = stack
	}
	out := make([]any, len(links))
	for index, item := range links {
		name, pkg := describeType(item.err)
		exception := map[string]any{"type": cut(name, maxType)}
		if pkg != "" {
			exception["module"] = cut(pkg, maxModule)
		}
		if message := errorMessage(item.err, calls); message != "" {
			exception["message"] = cutForScrub(message, maxMessage)
		}
		found := map[string]any{"type": how.kind, "handled": how.isHandled}
		if index > 0 {
			found = map[string]any{"type": "chained", "source": item.source, "parent_id": item.parent}
		}
		if len(links) > 1 {
			found["exception_id"] = index
		}
		if item.isGroup {
			found["is_exception_group"] = true
		}
		exception["mechanism"] = found
		if len(own[index]) > 0 {
			exception["frames"] = b.wire(own[index])
		}
		out[index] = exception
	}
	return out
}

// panicException makes the exception of a panic with a value that is not an error.
func (b *stackBuilder) panicException(value any, how mechanism, stack []frame, calls *appCalls) []any {
	exception := map[string]any{
		"type": "panic", "message": cutForScrub(valueText(value, calls), maxMessage),
		"mechanism": map[string]any{"type": how.kind, "handled": how.isHandled},
	}
	if len(stack) > 0 {
		exception["frames"] = b.wire(stack)
	}
	return []any{exception}
}

// valueText gives the text of a value: a string as it is, and other values as JSON.
func valueText(value any, calls *appCalls) string {
	if text, ok := value.(string); ok {
		return text
	}
	plain := serialize(value, 3, calls)
	if text, ok := plain.(string); ok {
		return text
	}
	data, err := json.Marshal(plain)
	if err != nil {
		return opaque(reflect.TypeOf(value))
	}
	return string(data)
}

var programCounter = reflect.TypeFor[uintptr]().Kind()

// stackOf reads the stack that an error brings with a StackTrace method, for example an error of
// github.com/pkg/errors. It uses reflection, so the SDK does not depend on that package.
func stackOf(err error, calls *appCalls) []frame {
	value := reflect.ValueOf(err)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil
	}
	method := value.MethodByName("StackTrace")
	if !method.IsValid() {
		return nil
	}
	kind := method.Type()
	if kind.NumIn() != 0 || kind.NumOut() != 1 || kind.Out(0).Kind() != reflect.Slice ||
		kind.Out(0).Elem().Kind() != programCounter {
		return nil
	}
	var pcs []uintptr
	calls.run(func() {
		found := method.Call(nil)[0]
		for index := range min(found.Len(), 1<<16) {
			pcs = append(pcs, uintptr(found.Index(index).Uint()))
		}
	})
	return appFrames(readFrames(pcs))
}

// matchesType reports if a name of IgnoreErrorTypes is the type of an error in the chain.
func matchesType(links []link, names []string) bool {
	for _, item := range links {
		name, pkg := describeType(item.err)
		if slices.Contains(names, name) || (pkg != "" && slices.Contains(names, pkg+"."+name)) {
			return true
		}
	}
	return false
}

func isAnyOf(err error, targets []error, calls *appCalls) bool {
	found := false
	for _, target := range targets {
		if target != nil && !found {
			calls.run(func() { found = errors.Is(err, target) })
		}
	}
	return found
}
