package mothtrap

import (
	"path"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
)

// buildInfo tells which packages belong to the app, to a dependency and to the standard library.
type buildInfo struct {
	// isKnown is false when the binary has no build information, for example from Bazel.
	isKnown bool
	// main is the main module. "go run file.go" gives no main module.
	main string
	// mainPackage is the import path of the package main.
	mainPackage string
	// modules has the longest paths first, because a module can be inside another one.
	modules  []moduleInfo
	revision string
	// standard is the path of the standard library in the file names of the frames. It is empty
	// for a build with -trimpath.
	standard string
}

type moduleInfo struct {
	path, version string
	// cache is the folder of the module in the module cache, for example
	// github.com/!burnt!sushi/toml@v1.4.0. It has the name of the fork when a "replace" gives one.
	cache string
	// isLocal is true for a module with no version: a "replace" with a folder, or a module of a
	// go.work file. It is code of the app.
	isLocal bool
}

// The import path of the files that the go command got as arguments.
const commandLine = "command-line-arguments"

var readBuild = sync.OnceValue(func() *buildInfo {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	return newBuildInfo(info, standardFolder())
})

func newBuildInfo(info *debug.BuildInfo, standard string) *buildInfo {
	build := &buildInfo{standard: standard}
	if info == nil {
		return build
	}
	build.isKnown = true
	build.main = info.Main.Path
	build.mainPackage = strings.TrimSuffix(info.Path, ".test")
	for _, module := range info.Deps {
		if module == nil {
			continue
		}
		source := module
		if module.Replace != nil {
			source = module.Replace
		}
		build.modules = append(build.modules, moduleInfo{
			path: module.Path, version: module.Version, cache: escapeModule(source.Path + "@" + source.Version),
			isLocal: source.Version == "" || source.Version == "(devel)",
		})
	}
	slices.SortFunc(build.modules, func(a, b moduleInfo) int { return len(b.path) - len(a.path) })
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			build.revision = setting.Value
		}
	}
	return build
}

// standardFolder finds the folder with the source of the standard library, from the file name of
// one of its functions.
func standardFolder() string {
	function := runtime.FuncForPC(reflect.ValueOf(runtime.GC).Pointer())
	if function == nil {
		return ""
	}
	file, _ := function.FileLine(function.Entry())
	folder, _, _ := strings.Cut(file, "runtime/mgc.go")
	return folder
}

type packageKind int

const (
	kindApp packageKind = iota
	kindStandard
	kindDependency
)

// place is where a package comes from. For a package with a known module, folder is the path of
// the package in the module.
type place struct {
	kind            packageKind
	module, version string
	folder          string
	hasFolder       bool
}

// locate finds the module of a package. The file is the name of a source file of the package.
func (b *buildInfo) locate(pkg, file string) place {
	if pkg == "main" {
		if b.mainPackage == "" || b.mainPackage == commandLine {
			return place{}
		}
		pkg = b.mainPackage
	}
	// The package of an external test has the folder of the package that it tests.
	pkg = strings.TrimSuffix(pkg, "_test")
	if pkg == commandLine {
		return place{}
	}
	if folder, ok := cutModule(pkg, b.main); ok {
		return place{module: b.main, folder: folder, hasFolder: true}
	}
	for _, module := range b.modules {
		folder, ok := cutModule(pkg, module.path)
		if !ok {
			continue
		}
		found := place{module: module.path, version: module.version, folder: folder, hasFolder: true}
		if !module.isLocal {
			found.kind = kindDependency
		}
		return found
	}
	if b.standard != "" && isAbsolute(file) {
		// A comparison of the paths also works with no build information.
		if strings.HasPrefix(file, b.standard) {
			return place{kind: kindStandard}
		}
		if module, version, folder, ok := cutModuleCache(file, pkg); ok {
			return place{kindDependency, module, version, folder, true}
		}
		return place{}
	}
	if first, _, _ := strings.Cut(pkg, "/"); !strings.Contains(first, ".") {
		return place{kind: kindStandard}
	}
	return place{}
}

// cutModule gives the folder of a package in a module.
func cutModule(pkg, module string) (string, bool) {
	if module == "" {
		return "", false
	}
	if pkg == module {
		return "", true
	}
	return strings.CutPrefix(pkg, module+"/")
}

// cutModuleCache reads the module, the version and the folder from a path of the module cache,
// for example .../pkg/mod/github.com/!burnt!sushi/toml@v1.4.0/decode.go.
func cutModuleCache(file, pkg string) (module, version, folder string, ok bool) {
	_, rest, found := strings.Cut(file, "/pkg/mod/")
	if !found {
		return "", "", "", false
	}
	escaped, rest, found := strings.Cut(rest, "@")
	if !found {
		return "", "", "", false
	}
	version, rest, _ = strings.Cut(rest, "/")
	module = unescapeModule(escaped)
	folder, ok = cutModule(pkg, module)
	if !ok {
		folder = strings.TrimSuffix(path.Dir(rest), ".")
	}
	return module, unescapeModule(version), folder, true
}

// escapeModule writes the form of the module cache, where "!b" means "B".
func escapeModule(text string) string {
	var out strings.Builder
	for _, letter := range text {
		if letter >= 'A' && letter <= 'Z' {
			out.WriteByte('!')
			letter += 'a' - 'A'
		}
		out.WriteRune(letter)
	}
	return out.String()
}

// unescapeModule reads the form of the module cache.
func unescapeModule(text string) string {
	var out strings.Builder
	isUpper := false
	for _, letter := range text {
		if letter == '!' {
			isUpper = true
			continue
		}
		if isUpper && letter >= 'a' && letter <= 'z' {
			letter -= 'a' - 'A'
		}
		isUpper = false
		out.WriteRune(letter)
	}
	return out.String()
}

// isAbsolute works for the paths of each operating system, because a binary can come from another
// one. The compiler writes "/" on Windows also.
func isAbsolute(file string) bool {
	if strings.HasPrefix(file, "/") {
		return true
	}
	return len(file) > 2 && file[1] == ':' && (file[2] == '/' || file[2] == '\\')
}
