package mothtrap

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestSplitSymbol(t *testing.T) {
	for symbol, want := range map[string][2]string{
		"main.main": {"main", "main"},
		"example.com/shop/orders.(*Server).handle.func1": {"example.com/shop/orders", "(*Server).handle.func1"},
		"gopkg.in/yaml%2ev3.Unmarshal":                   {"gopkg.in/yaml.v3", "Unmarshal"},
		"shop/orders.Map[...].Get":                       {"shop/orders", "Map[...].Get"},
		"shop/orders.Get[github.com/acme/orders.Order]":  {"shop/orders", "Get[github.com/acme/orders.Order]"},
		"net/http.HandlerFunc.ServeHTTP":                 {"net/http", "HandlerFunc.ServeHTTP"},
		"github.com/BurntSushi/toml.(*MetaData).unify":   {"github.com/BurntSushi/toml", "(*MetaData).unify"},
		"_cgo_runtime": {"", "_cgo_runtime"},
	} {
		pkg, function := splitSymbol(symbol)
		if got := [2]string{pkg, function}; got != want {
			t.Errorf("%s gives %q, want %q", symbol, got, want)
		}
	}
}

func shopBuild(standard string) *buildInfo {
	return newBuildInfo(&debug.BuildInfo{
		Path: "shop/cmd/api", Main: debug.Module{Path: "shop", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "github.com/BurntSushi/toml", Version: "v1.4.0"},
			{Path: "github.com/aws/sdk", Version: "v1.0.0"},
			{Path: "github.com/aws/sdk/service", Version: "v1.2.0"},
			{Path: "forked.example/lib", Version: "v1.0.0", Replace: &debug.Module{Path: "other.example/lib", Version: "v1.1.0"}},
			{Path: "local.example/lib", Version: "v0.0.0", Replace: &debug.Module{Path: "../lib", Version: "(devel)"}},
			{Path: "workspace.example/tools", Version: "(devel)"},
			{Path: "corp/secrets", Version: "v3.0.0"},
			nil,
		},
	}, standard)
}

func TestThePathsOfTheFrames(t *testing.T) {
	const home = "/home/ana/shop"
	const cache = "/home/ana/go/pkg/mod/"
	cases := map[string]struct {
		pkg, plain, trimmed, want string
		isApp                     bool
	}{
		"app":                {"shop/orders", home + "/orders/orders.go", "shop/orders/orders.go", "orders/orders.go", true},
		"module root":        {"shop", home + "/shop.go", "shop/shop.go", "shop.go", true},
		"main":               {"main", home + "/cmd/api/main.go", "shop/cmd/api/main.go", "cmd/api/main.go", true},
		"external test":      {"shop/orders_test", home + "/orders/orders_test.go", "shop/orders/orders_test.go", "orders/orders_test.go", true},
		"standard":           {"net/http", "/opt/go/src/net/http/server.go", "net/http/server.go", "$GOROOT/src/net/http/server.go", false},
		"linked standard":    {"runtime", "/opt/go/src/internal/runtime/maps/fast.go", "internal/runtime/maps/fast.go", "$GOROOT/src/internal/runtime/maps/fast.go", false},
		"vendored standard":  {"vendor/golang.org/x/net/idna", "/opt/go/src/vendor/golang.org/x/net/idna/idna.go", "vendor/golang.org/x/net/idna/idna.go", "$GOROOT/src/vendor/golang.org/x/net/idna/idna.go", false},
		"dependency":         {"github.com/BurntSushi/toml", cache + "github.com/!burnt!sushi/toml@v1.4.0/decode.go", "github.com/BurntSushi/toml@v1.4.0/decode.go", "github.com/BurntSushi/toml@v1.4.0/decode.go", false},
		"vendor folder":      {"github.com/BurntSushi/toml/internal", home + "/vendor/github.com/BurntSushi/toml/internal/tz.go", "github.com/BurntSushi/toml@v1.4.0/internal/tz.go", "github.com/BurntSushi/toml@v1.4.0/internal/tz.go", false},
		"nested module":      {"github.com/aws/sdk/service/s3", cache + "github.com/aws/sdk/service@v1.2.0/s3/api.go", "github.com/aws/sdk/service@v1.2.0/s3/api.go", "github.com/aws/sdk/service@v1.2.0/s3/api.go", false},
		"fork":               {"forked.example/lib/a", cache + "other.example/lib@v1.1.0/a/a.go", "forked.example/lib@v1.0.0/a/a.go", "forked.example/lib@v1.0.0/a/a.go", false},
		"local replace":      {"local.example/lib/a", "/home/ana/lib/a/a.go", "local.example/lib@v0.0.0/a/a.go", "local.example/lib/a/a.go", true},
		"workspace":          {"workspace.example/tools", "/home/ana/tools/x.go", "workspace.example/tools/x.go", "workspace.example/tools/x.go", true},
		"no dot in its name": {"corp/secrets", cache + "corp/secrets@v3.0.0/get.go", "corp/secrets@v3.0.0/get.go", "corp/secrets@v3.0.0/get.go", false},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			for kind, build := range map[string]*buildInfo{"plain": shopBuild("/opt/go/src/"), "trimpath": shopBuild("")} {
				file := test.plain
				if kind == "trimpath" {
					file = test.trimmed
				}
				builder := newStackBuilder(&Options{}, build)
				got := builder.frame(&frame{pkg: test.pkg, function: "Run", file: file, line: 7})
				want := map[string]any{"file": test.want, "module": test.pkg, "function": "Run", "line": 7}
				if test.isApp && kind == "plain" {
					want["abs_path"] = test.plain
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s: got %v, want %v", kind, got, want)
				}
			}
		})
	}
}

// Before Go 1.27, a closure of a function that the compiler inlined has the package of the caller in
// its name. The file has the true package.
func TestTheClosureOfAnInlinedFunction(t *testing.T) {
	const home = "/home/ana/shop"
	const cache = "/home/ana/go/pkg/mod/"
	start := frame{pkg: "main", function: "main", file: home + "/cmd/api/main.go", line: 1}
	for name, test := range map[string]struct {
		pkg, plain, trimmed, wantPackage, wantFile string
	}{
		"app":             {"main", home + "/orders/orders.go", "shop/orders/orders.go", "shop/orders", "orders/orders.go"},
		"module root":     {"main", home + "/shop.go", "shop/shop.go", "shop", "shop.go"},
		"own closure":     {"main", home + "/cmd/api/main.go", "shop/cmd/api/main.go", "main", "cmd/api/main.go"},
		"external test":   {"shop/orders_test", home + "/orders/orders_test.go", "shop/orders/orders_test.go", "shop/orders_test", "orders/orders_test.go"},
		"dependency":      {"main", cache + "github.com/!burnt!sushi/toml@v1.4.0/internal/tz.go", "github.com/BurntSushi/toml@v1.4.0/internal/tz.go", "github.com/BurntSushi/toml/internal", "github.com/BurntSushi/toml@v1.4.0/internal/tz.go"},
		"another cache":   {"shop/orders", "/cache/github.com/aws/sdk/service@v1.2.0/s3/api.go", "github.com/aws/sdk/service@v1.2.0/s3/api.go", "github.com/aws/sdk/service/s3", "github.com/aws/sdk/service@v1.2.0/s3/api.go"},
		"fork":            {"main", cache + "other.example/lib@v1.1.0/a/a.go", "forked.example/lib@v1.0.0/a/a.go", "forked.example/lib/a", "forked.example/lib@v1.0.0/a/a.go"},
		"vendor folder":   {"main", home + "/vendor/github.com/BurntSushi/toml/tz.go", "github.com/BurntSushi/toml@v1.4.0/tz.go", "github.com/BurntSushi/toml", "github.com/BurntSushi/toml@v1.4.0/tz.go"},
		"standard":        {"main", "/opt/go/src/slices/sort.go", "slices/sort.go", "slices", "$GOROOT/src/slices/sort.go"},
		"linked standard": {"runtime", "/opt/go/src/internal/runtime/maps/fast.go", "internal/runtime/maps/fast.go", "runtime", "$GOROOT/src/internal/runtime/maps/fast.go"},
	} {
		for kind, build := range map[string]*buildInfo{"plain": shopBuild("/opt/go/src/"), "trimpath": shopBuild("")} {
			first, file := start, test.plain
			if kind == "trimpath" {
				first.file, file = "shop/cmd/api/main.go", test.trimmed
			}
			builder := newStackBuilder(&Options{}, build)
			found, _ := builder.wire([]frame{{test.pkg, "main.Run.func1", file, 7}, first})[0].(map[string]any)
			if found["module"] != test.wantPackage || found["file"] != test.wantFile || found["function"] != "main.Run.func1" {
				t.Errorf("%s, %s: got %v", name, kind, found)
			}
		}
	}
}

// With a "replace" or a go.work file, the SDK has no version in the build information. Its frames are
// not code of the app.
func TestTheFramesOfTheSDK(t *testing.T) {
	folder := filepath.ToSlash(t.TempDir())
	if err := os.WriteFile(filepath.Join(filepath.FromSlash(folder), "http.go"), []byte("one\ntwo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := func(standard string) *buildInfo {
		return newBuildInfo(&debug.BuildInfo{
			Path: "shop/cmd/api", Main: debug.Module{Path: "shop", Version: "(devel)"},
			Deps: []*debug.Module{
				{Path: modulePath, Version: "v0.0.0", Replace: &debug.Module{Path: "../sdk", Version: "(devel)"}},
				{Path: ginPath, Version: "(devel)"},
			},
		}, standard)
	}
	for _, test := range []struct{ pkg, file, want string }{
		{modulePath, "http.go", modulePath + "@v" + Version + "/http.go"},
		{modulePath + "/internal/scrub", "internal/scrub/scrub.go", modulePath + "@v" + Version + "/internal/scrub/scrub.go"},
		{ginPath, "gin/gin.go", ginPath + "@v" + Version + "/gin.go"},
	} {
		for name, build := range map[string]*buildInfo{
			"plain": local("/opt/go/src/"), "trimpath": local(""), "no build information": newBuildInfo(nil, "/opt/go/src/"),
		} {
			file := folder + "/" + test.file
			if name == "trimpath" {
				file = modulePath + "/" + test.file
			}
			for _, options := range []*Options{{ContextLines: 5}, {ContextLines: 5, ProjectRoot: folder}} {
				got := newStackBuilder(options, build).frame(&frame{test.pkg, "(*handler).ServeHTTP", file, 1})
				want := map[string]any{"file": test.want, "module": test.pkg, "function": "(*handler).ServeHTTP", "line": 1}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s, %s: got %v, want %v", test.pkg, name, got, want)
				}
			}
		}
	}
	builder := newStackBuilder(&Options{ContextLines: 5, InAppInclude: []string{modulePath}}, local("/opt/go/src/"))
	got := builder.frame(&frame{modulePath, "(*handler).ServeHTTP", folder + "/http.go", 1})
	if got["in_app"] != true || got["context"] == nil || got["file"] != modulePath+"@v"+Version+"/http.go" {
		t.Errorf("with InAppInclude: got %v", got)
	}
}

func TestTheClosureOfAnUnknownFolder(t *testing.T) {
	builder := newStackBuilder(&Options{}, shopBuild("/opt/go/src/"))
	closure := frame{"main", "main.Run.func1", "/not/on/this/disk/orders/orders.go", 7}
	if got := builder.frame(&closure); got["file"] != "orders.go" || got["module"] != "main" {
		t.Errorf("got %v", got)
	}
	// A later stack tells where the module is.
	builder.wire([]frame{{"shop/users", "Load", "/not/on/this/disk/users/users.go", 1}})
	if got := builder.frame(&closure); got["file"] != "orders/orders.go" || got["module"] != "shop/orders" {
		t.Errorf("got %v", got)
	}
	// Another build system writes other file names.
	builder = newStackBuilder(&Options{}, newBuildInfo(nil, ""))
	if got := builder.frame(&frame{"acme.example/shop", "Run.func1", "src/shop/shop.go", 7}); got["module"] != "acme.example/shop" {
		t.Errorf("got %v", got)
	}
}

func TestInitFindsTheFolderOfTheModule(t *testing.T) {
	start(t, Options{})
	want := path.Dir(readFrames(callers())[0].file)
	if got := active().stacks.modules.folders[modulePath]; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestThePathsWithNoBuildInformation(t *testing.T) {
	builder := newStackBuilder(&Options{}, newBuildInfo(nil, "/opt/go/src/"))
	for file, want := range map[string]struct{ pkg, file string }{
		"/opt/go/src/net/http/server.go":                                     {"net/http", "$GOROOT/src/net/http/server.go"},
		"/root/go/pkg/mod/github.com/!burnt!sushi/toml@v1.4.0/sub/decode.go": {"github.com/BurntSushi/toml/sub", "github.com/BurntSushi/toml@v1.4.0/sub/decode.go"},
		"/not/on/this/disk/orders.go":                                        {"shop/orders", "orders.go"},
		`C:\shop\orders\orders.go`:                                           {"shop/orders", "orders.go"},
	} {
		got, _, _ := builder.path(&frame{pkg: want.pkg, file: file})
		if got != want.file {
			t.Errorf("%s gives %q, want %q", file, got, want.file)
		}
	}
}

func TestProjectRoot(t *testing.T) {
	builder := newStackBuilder(&Options{ProjectRoot: "/home/ana/"}, shopBuild("/opt/go/src/"))
	for file, want := range map[string]string{
		"/home/ana/shop/orders/orders.go": "shop/orders/orders.go",
		"/srv/shop/orders/orders.go":      "orders/orders.go",
	} {
		if got, _, _ := builder.path(&frame{pkg: "shop/orders", file: file}); got != want {
			t.Errorf("%s gives %q, want %q", file, got, want)
		}
	}
}

func TestAbsoluteRoot(t *testing.T) {
	folder, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for root, want := range map[string]string{
		"/home/ana/":        "/home/ana",
		"/home/ana/shop/..": "/home/ana",
		"C:/shop":           "C:/shop",
		"/":                 "/",
		".":                 filepath.ToSlash(folder),
		"cmd":               filepath.ToSlash(folder) + "/cmd",
	} {
		if got := absoluteRoot(root); got != want {
			t.Errorf("%s gives %q, want %q", root, got, want)
		}
	}
}

func TestAFileWithNoModule(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "cmd", "tool")
	if err := os.MkdirAll(folder, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module tool\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := newBuildInfo(&debug.BuildInfo{Path: commandLine}, "/opt/go/src/")
	builder := newStackBuilder(&Options{}, build)
	for range 2 {
		got, _, kind := builder.path(&frame{pkg: "main", file: filepath.ToSlash(filepath.Join(folder, "main.go"))})
		if got != "cmd/tool/main.go" || kind != kindApp {
			t.Errorf("got %q", got)
		}
	}
	if got, _, _ := builder.path(&frame{pkg: "main", file: "./main.go"}); got != "./main.go" {
		t.Errorf("got %q", got)
	}
}

func TestInAppRules(t *testing.T) {
	here, _ := filepath.Abs("vendor")
	builder := newStackBuilder(&Options{
		InAppInclude: []string{"github.com/BurntSushi/toml", "shop/cmd/api", "/srv/lib/", " "},
		InAppExclude: []string{"shop/generated", "./vendor"},
	}, shopBuild("/opt/go/src/"))
	for _, test := range []struct {
		pkg, file string
		want      any
	}{
		{"github.com/BurntSushi/toml", "/x/decode.go", true},
		{"github.com/BurntSushi/toml/internal", "/x/tz.go", true},
		{"github.com/BurntSushi/tomlx", "/x/tz.go", nil},
		{"main", "/x/main.go", true},
		{"other", "/srv/lib/a.go", true},
		{"shop/generated/api", "/x/api.go", false},
		{"github.com/BurntSushi/toml", filepath.ToSlash(here) + "/decode.go", false},
		{"shop/orders", "/x/orders.go", nil},
	} {
		if got := builder.frame(&frame{pkg: test.pkg, file: test.file, line: 1})["in_app"]; got != test.want {
			t.Errorf("%s in %s gives %v, want %v", test.pkg, test.file, got, test.want)
		}
	}
}

func TestTheSourceLines(t *testing.T) {
	file := filepath.ToSlash(filepath.Join(t.TempDir(), "orders.go"))
	if err := os.WriteFile(file, []byte("one\r\ntwo\nthree\nfour\nfive"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := shopBuild("/opt/go/src/")
	for _, test := range []struct {
		pkg   string
		line  int
		lines int
		want  any
	}{
		{"shop/orders", 3, 1, map[string]any{"pre": []any{"two"}, "line": "three", "post": []any{"four"}}},
		{"shop/orders", 1, 5, map[string]any{"line": "one", "post": []any{"two", "three", "four", "five"}}},
		{"shop/orders", 5, 5, map[string]any{"pre": []any{"one", "two", "three", "four"}, "line": "five"}},
		{"shop/orders", 6, 5, nil},
		{"shop/orders", 3, 0, nil},
		{"github.com/BurntSushi/toml", 3, 5, nil},
	} {
		builder := newStackBuilder(&Options{}, build)
		builder.contextLines = test.lines
		if got := builder.frame(&frame{pkg: test.pkg, file: file, line: test.line})["context"]; !reflect.DeepEqual(got, test.want) {
			t.Errorf("%+v gives %v", test, got)
		}
	}
	builder := newStackBuilder(&Options{}, shopBuild(path.Dir(file)+"/"))
	builder.contextLines = 5
	if builder.frame(&frame{pkg: "net/http", file: file, line: 3})["context"] != nil {
		t.Error("the standard library has source lines")
	}
	builder = newStackBuilder(&Options{InAppInclude: []string{"github.com/BurntSushi"}}, build)
	builder.contextLines = 5
	if builder.frame(&frame{pkg: "github.com/BurntSushi/toml", file: file, line: 3})["context"] == nil {
		t.Error("an in-app rule must give the source lines")
	}
}

func recurse(depth int, end func()) {
	if depth == 0 {
		end()
		return
	}
	recurse(depth-1, end)
}

func TestALongStack(t *testing.T) {
	memory := start(t, Options{})
	recurse(3000, func() { CaptureError(background, io.EOF) })
	frames, _ := at(onlyEvent(t, memory), "exceptions.0.frames").([]any)
	if len(frames) != maxFrames {
		t.Fatalf("got %d frames", len(frames))
	}
	expect(t, frames, map[string]any{"0.function": "TestALongStack.func1", "-1.function": "tRunner", "-2.function": "TestALongStack"})
}

// withStack has the stack method of github.com/pkg/errors.
type withStack struct {
	error
	stack []uintptr
}

type (
	programPlace uintptr
	placeList    []programPlace
)

func (w *withStack) StackTrace() placeList {
	out := make(placeList, len(w.stack))
	for index, pc := range w.stack {
		out[index] = programPlace(pc)
	}
	return out
}

func newWithStack(err error) error {
	pcs := make([]uintptr, 32)
	return &withStack{err, pcs[:runtime.Callers(2, pcs)]}
}

type otherStack struct{ error }

func (otherStack) StackTrace() string { return "text" }

func TestTheStackOfAnError(t *testing.T) {
	memory := start(t, Options{})
	makeError := func() error { return newWithStack(io.EOF) }
	CaptureError(background, fmt.Errorf("read: %w", makeError()))
	CaptureError(background, otherStack{io.EOF})
	func() {
		defer func() { CapturePanic(background, recover()) }()
		panic(makeError())
	}()
	found := events(t, memory)
	expect(t, found[0], map[string]any{
		"exceptions.0.frames": nil, "exceptions.0.type": "error", "exceptions.1.type": "withStack",
		"exceptions.1.frames.0.function": "TestTheStackOfAnError.func1",
	})
	expect(t, found[1], map[string]any{"exceptions.0.frames.0.function": "TestTheStackOfAnError"})
	// The stack of a panic tells more than the stack of its error.
	expect(t, found[2], map[string]any{"exceptions.0.frames.0.function": "TestTheStackOfAnError.func2"})
}

type groupError struct{ members []error }

func (g groupError) Error() string   { return "group" }
func (g groupError) Unwrap() []error { return g.members }

func TestTheErrorChain(t *testing.T) {
	memory := start(t, Options{})
	pathError := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrNotExist}
	CaptureError(background, fmt.Errorf("load: %w", errors.Join(valueError{"a"}, fmt.Errorf("b: %w", pathError), pathError)))
	event := onlyEvent(t, memory)
	expect(t, event, map[string]any{
		"exceptions.0.type": "error", "exceptions.0.module": nil, "exceptions.0.mechanism.exception_id": 0.0,
		"exceptions.0.mechanism.parent_id": nil, "exceptions.0.mechanism.source": nil,
		"exceptions.0.mechanism.is_exception_group": nil,
		"exceptions.1.type":                         "error", "exceptions.1.mechanism.type": "chained",
		"exceptions.1.mechanism.source": "unwrap", "exceptions.1.mechanism.parent_id": 0.0,
		"exceptions.1.mechanism.is_exception_group": true, "exceptions.1.mechanism.handled": nil,
		"exceptions.2.type": "valueError", "exceptions.2.mechanism.source": "errors[0]", "exceptions.2.mechanism.parent_id": 1.0,
		"exceptions.3.type": "error", "exceptions.3.mechanism.source": "errors[1]", "exceptions.3.mechanism.parent_id": 1.0,
		"exceptions.4.type": "PathError", "exceptions.4.module": "io/fs", "exceptions.4.mechanism.source": "unwrap",
		"exceptions.4.mechanism.parent_id": 3.0, "exceptions.4.mechanism.exception_id": 4.0,
		"exceptions.5.message": "file does not exist", "exceptions.6": nil, "exceptions.1.frames": nil,
		"contexts.exception.Op": "open",
	})
}

type loopError struct{ next error }

func (*loopError) Error() string   { return "loop" }
func (l *loopError) Unwrap() error { return l.next }

func TestTheErrorChainEnds(t *testing.T) {
	loop := &loopError{}
	loop.next = &loopError{loop}
	if links := errorTree(loop, &appCalls{}); len(links) != 2 {
		t.Errorf("a loop gives %d errors", len(links))
	}
	var deep error = valueError{"x"}
	for range 30 {
		deep = fmt.Errorf("more: %w", deep)
	}
	if links := errorTree(deep, &appCalls{}); len(links) != maxExceptions {
		t.Errorf("a long chain gives %d errors", len(links))
	}
	if links := errorTree(groupError{[]error{nil, io.EOF, brokenError{}}}, &appCalls{}); len(links) != 3 || links[1].source != "errors[1]" {
		t.Errorf("a group gives %+v", links)
	}
}

type generic[T any] struct{ value T }

func (g generic[T]) Error() string { return fmt.Sprint(g.value) }

func TestTheTypeOfAnError(t *testing.T) {
	for _, test := range []struct {
		err       error
		name, pkg string
	}{
		{errors.New("x"), "error", ""},
		{fmt.Errorf("x: %w", io.EOF), "error", ""},
		{fmt.Errorf("x: %w %w", io.EOF, io.EOF), "error", ""},
		{errors.Join(io.EOF), "error", ""},
		{struct{ error }{io.EOF}, "error", ""},
		{valueError{}, "valueError", modulePath},
		{&paymentError{}, "paymentError", modulePath},
		{generic[int]{}, "generic[int]", modulePath},
		{&fs.PathError{}, "PathError", "io/fs"},
	} {
		if name, pkg := describeType(test.err); name != test.name || pkg != test.pkg {
			t.Errorf("%T gives %q and %q", test.err, name, pkg)
		}
	}
	for name := range namelessTypes {
		if !strings.Contains(name, ".") {
			t.Errorf("the type %q has no package", name)
		}
	}
}
