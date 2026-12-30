package mothtrap

import (
	"archive/zip"
	"encoding/json"
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// shopFiles is an app with a package that has no dot in its path, a dependency with an uppercase
// letter, and a module in a local folder.
var shopFiles = map[string]string{
	"shop/go.mod": `module shop

go 1.25.0

require (
	github.com/amedina068/mothtrap-go v0.0.0
	local.example/tools v0.0.0
	proxy.example/Lib v1.2.3
)

replace github.com/amedina068/mothtrap-go => SDK

replace local.example/tools => ../tools
`,
	"shop/cmd/api/main.go": `package main

import (
	"encoding/json"
	"os"
	"time"

	"github.com/amedina068/mothtrap-go"
	"shop/orders"
)

func main() {
	memory := &mothtrap.MemoryTransport{}
	if err := mothtrap.Init(mothtrap.Options{Transport: memory}); err != nil {
		panic(err)
	}
	orders.Run()
	mothtrap.Flush(time.Minute)
	_ = json.NewEncoder(os.Stdout).Encode(memory.Events())
}
`,
	"shop/orders/orders.go": `package orders

import (
	"context"
	"errors"
	"sort"

	"github.com/amedina068/mothtrap-go"
	"local.example/tools"
	lib "proxy.example/Lib/sub"
)

type swapper struct{ sort.Interface }

func (swapper) Less(int, int) bool {
	mothtrap.CaptureError(context.Background(), errors.New("no money"))
	return false
}

func Run() {
	lib.Call(func() { tools.Call(func() { sort.Stable(swapper{sort.IntSlice{2, 1}}) }) })
}
`,
	"tools/go.mod":   "module local.example/tools\n\ngo 1.25.0\n",
	"tools/tools.go": "package tools\n\nfunc Call(f func()) { f() }\n",
}

const (
	libModule  = "module proxy.example/Lib\n\ngo 1.25.0\n"
	libPackage = "package sub\n\nfunc Call(f func()) { f() }\n"
)

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeProxy makes a module proxy in a folder, so that the test needs no network.
func writeProxy(t *testing.T, root string) {
	t.Helper()
	folder := filepath.Join(root, "proxy.example", "!lib", "@v")
	writeFile(t, filepath.Join(folder, "list"), "v1.2.3\n")
	writeFile(t, filepath.Join(folder, "v1.2.3.info"), `{"Version":"v1.2.3"}`)
	writeFile(t, filepath.Join(folder, "v1.2.3.mod"), libModule)
	file, err := os.Create(filepath.Join(folder, "v1.2.3.zip"))
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for name, text := range map[string]string{"go.mod": libModule, "sub/sub.go": libPackage} {
		entry, err := archive.Create("proxy.example/Lib@v1.2.3/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
}

func goCommand(t *testing.T, folder string, environment []string, arguments ...string) []byte {
	t.Helper()
	command := exec.Command(arguments[0], arguments[1:]...)
	command.Dir = folder
	command.Env = append(os.Environ(), environment...)
	var errors strings.Builder
	command.Stderr = &errors
	out, err := command.Output()
	if err != nil {
		t.Fatalf("%v: %v\n%s", arguments, err, errors.String())
	}
	return out
}

// TestTheFramesOfRealBuilds builds an app with the go command and reads the event of the app. The
// file names in the binary are different with -trimpath, and the event must stay the same.
func TestTheFramesOfRealBuilds(t *testing.T) {
	if testing.Short() {
		t.Skip("the builds are slow")
	}
	for _, tool := range []string{"go", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not in the PATH", tool)
		}
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sdk, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range shopFiles {
		writeFile(t, filepath.Join(root, filepath.FromSlash(name)), strings.ReplaceAll(text, "SDK", filepath.ToSlash(sdk)))
	}
	writeProxy(t, filepath.Join(root, "proxy"))
	shop := filepath.Join(root, "shop")
	proxy := filepath.ToSlash(filepath.Join(root, "proxy"))
	environment := []string{
		"GOPROXY=file:///" + strings.TrimPrefix(proxy, "/"), "GONOSUMDB=*", "GONOPROXY=none", "GOPRIVATE=", "GOWORK=off",
		"GOMODCACHE=" + filepath.Join(root, "modules"), "GOFLAGS=-modcacherw -mod=mod",
		"MOTHTRAP_RELEASE=", "MOTHTRAP_ENABLED=", "MOTHTRAP_DEBUG=",
	}
	goCommand(t, shop, environment, "git", "init", "-q")
	goCommand(t, shop, environment, "git", "add", ".")
	goCommand(t, shop, environment, "git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
		"commit", "-q", "-m", "test")
	commit := strings.TrimSpace(string(goCommand(t, shop, environment, "git", "rev-parse", "HEAD")))

	for name, flags := range map[string][]string{
		"plain": {"-buildvcs=true"}, "trimpath": {"-buildvcs=true", "-trimpath"}, "no stamp": {"-buildvcs=false"},
	} {
		t.Run(name, func(t *testing.T) {
			binary := filepath.Join(root, strings.ReplaceAll(name, " ", "-")+".exe")
			arguments := append([]string{"go", "build", "-p", "4", "-o", binary}, flags...)
			goCommand(t, shop, environment, append(arguments, "./cmd/api")...)
			// The last case reads the commit from the files of git in the current folder.
			folder := root
			if name == "no stamp" {
				folder = shop
			}
			var found []Event
			if err := json.Unmarshal(goCommand(t, folder, environment, binary), &found); err != nil {
				t.Fatal(err)
			}
			if len(found) != 1 {
				t.Fatalf("got %d events", len(found))
			}
			want := map[string]any{"release": commit[:7]}
			// The function in frame 4 is a closure in a closure, and each version of Go gives it another
			// name. Before Go 1.27, the name of a closure starts with the function that got its code.
			closure := "Run.func1"
			if version.Compare(runtime.Version(), "go1.27") < 0 {
				closure = "main.Run.func1"
			}
			for path, value := range map[string]any{
				"0.function": "swapper.Less", "0.module": "shop/orders", "0.file": "orders/orders.go", "0.line": 16.0,
				"1.module": "sort", "1.function": "insertionSort", "1.file": "$GOROOT/src/sort/zsortinterface.go", "1.abs_path": nil,
				"3.function": "Stable", "3.file": "$GOROOT/src/sort/sort.go",
				"4.module": "shop/orders", "4.file": "orders/orders.go",
				"5.module": "local.example/tools", "5.function": "Call", "5.file": "local.example/tools/tools.go",
				"6.function": closure, "6.module": "shop/orders", "6.file": "orders/orders.go", "7.module": "proxy.example/Lib/sub", "7.function": "Call",
				"7.file": "proxy.example/Lib@v1.2.3/sub/sub.go", "7.abs_path": nil, "7.context": nil, "8.function": "Run",
				"9.module": "main", "9.function": "main", "9.file": "cmd/api/main.go", "10": nil,
			} {
				want["exceptions.0.frames."+path] = value
			}
			if name != "trimpath" {
				want["exceptions.0.frames.0.abs_path"] = filepath.ToSlash(filepath.Join(shop, "orders", "orders.go"))
				want["exceptions.0.frames.0.context.line"] = "\tmothtrap.CaptureError(context.Background(), errors.New(\"no money\"))"
			} else {
				want["exceptions.0.frames.0.abs_path"], want["exceptions.0.frames.0.context"] = nil, nil
			}
			expect(t, found[0], want)
		})
	}
}
