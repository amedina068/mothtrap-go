// Package examples tests the code of the README and of the documents.
package examples

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	// The code of the documents needs these packages in go.mod.
	_ "github.com/amedina068/mothtrap-go/gin"
	_ "github.com/gin-gonic/gin"
)

var goBlock = regexp.MustCompile("(?ms)^( *)```go\n(.*?)^ *```$")

// stubs are the names of the app that the documents use and do not declare.
const stubs = `package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/amedina068/mothtrap-go"
	"github.com/labstack/echo/v4"
)

type (
	Order struct{ ID string; Items []string }
	Job   struct{ Name string; Attempts int }
	User  struct{ ID, Username, Plan string }
)

func (Job) Run(context.Context) error { return errors.New("stub") }

var (
	order   Order
	mux     = http.NewServeMux()
	options mothtrap.Options
	errCardDeclined = errors.New("stub")
)

func charge(context.Context, Order) error  { return errors.New("stub") }
func sendMail(context.Context, Order)      {}
func currentUser(*http.Request) *User      { return nil }
func identifyUser(next http.Handler) http.Handler { return next }
func checkout(context.Context) error       { return errCardDeclined }
func showOrder(http.ResponseWriter, *http.Request) {}
var _ echo.Context
`

func documents(t *testing.T) map[string]string {
	t.Helper()
	names, err := filepath.Glob("../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, name := range append(names, "../README.md") {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found[filepath.Base(name)] = string(data)
	}
	return found
}

// packages are the imports that the test adds to a block with no import line.
var packages = map[string]string{
	"context": "context", "errors": "errors", "gin": "github.com/gin-gonic/gin", "http": "net/http", "log": "log", "mothtrap": "github.com/amedina068/mothtrap-go",
	"mothtrapgin": "github.com/amedina068/mothtrap-go/gin", "os": "os", "regexp": "regexp", "slog": "log/slog", "sql": "database/sql", "testing": "testing", "time": "time",
}

var packageUse = regexp.MustCompile(`\b([a-z]+)\.[A-Z]`)

// file makes a full source file from a block. A block can be a file, declarations with their
// imports, or a part of them. The test adds the imports to a part.
func file(t *testing.T, block string) string {
	t.Helper()
	parses := func(text string) bool {
		_, err := parser.ParseFile(token.NewFileSet(), "", text, 0)
		return err == nil
	}
	if strings.HasPrefix(block, "package ") {
		return block
	}
	if strings.HasPrefix(block, "import ") {
		return "package main\n\n" + block
	}
	var head strings.Builder
	head.WriteString("package main\n\n")
	used := map[string]bool{}
	for _, match := range packageUse.FindAllStringSubmatch(block, -1) {
		if path := packages[match[1]]; path != "" && !used[path] {
			used[path] = true
			fmt.Fprintf(&head, "import %q\n", path)
		}
	}
	if text := head.String() + block; parses(text) {
		return text
	}
	if !used["context"] {
		head.WriteString("import \"context\"\n")
	}
	text := head.String() + "\nfunc block(ctx context.Context) {\n" + block + "\n}\n"
	if !parses(text) {
		t.Fatalf("this block is not Go code:\n%s", block)
	}
	return text
}

// TestTheCodeOfTheDocuments compiles each Go block of the README and of the documents.
func TestTheCodeOfTheDocuments(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not in the PATH")
	}
	folder := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	module, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	write("go.mod", strings.ReplaceAll(string(module), "=> ../", "=> "+filepath.ToSlash(root)+"/"))
	write("go.sum", string(sums))
	count := 0
	for name, text := range documents(t) {
		for index, match := range goBlock.FindAllStringSubmatch(text, -1) {
			block := strings.ReplaceAll("\n"+match[2], "\n"+match[1], "\n")[1:]
			source := file(t, block)
			place := fmt.Sprintf("%s_%d", strings.TrimSuffix(strings.ToLower(name), ".md"), index+1)
			fileName := "block.go"
			if strings.Contains(block, "*testing.T") {
				fileName = "block_test.go"
			}
			write(place+"/"+fileName, source)
			extra := stubs
			if strings.Contains(block, "func identifyUser(") {
				extra = strings.Replace(extra, "func identifyUser(", "func otherUser(", 1)
			}
			if strings.Contains(block, "labstack/echo") {
				extra = strings.Replace(extra, "func showOrder(http.ResponseWriter, *http.Request) {}",
					"func showOrder(echo.Context) error { return nil }", 1)
			}
			if !strings.Contains(block, "func main()") {
				extra += "\nfunc main() {}\n"
			}
			write(place+"/stubs.go", extra)
			count++
		}
	}
	if count < 15 {
		t.Errorf("the documents have only %d Go blocks", count)
	}
	command := exec.Command("go", "vet", "./...")
	command.Dir = folder
	command.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if out, err := command.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

// TestTheRecipes makes sure that the README has the code that the other tests run.
func TestTheRecipes(t *testing.T) {
	readme := documents(t)["README.md"]
	for _, name := range []string{"chi/chi.go", "echo/echo.go"} {
		data, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		_, code, _ := strings.Cut(string(data), "\n\n")
		if !strings.Contains(readme, "```go\n"+code+"```") {
			t.Errorf("the README does not have the code of %s", name)
		}
	}
}
