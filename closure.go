package mothtrap

import (
	"path"
	"regexp"
	"strings"
	"sync"
)

// The compiler copies the code of a small function into its caller. Before Go 1.27, a closure of
// such a function gets the name of the caller: a closure of shop/orders.Run has the name
// main.main.Run.func1. Then the package in the name is wrong, and only the file tells the package.

// closureName finds the names that the compiler makes, for example Run.func1 and Run.gowrap2.
var closureName = regexp.MustCompile(`\.(func|gowrap|deferwrap)[0-9]|-range[0-9]`)

// moduleFolders has the folder of each module of the app, as the file names of the frames have it.
type moduleFolders struct {
	mutex   sync.Mutex
	folders map[string]string
}

// learn reads the folders of the modules from the frames. The name of a function with a
// declaration always has the true package.
func (b *stackBuilder) learn(frames []frame) {
	for index := range frames {
		f := &frames[index]
		file := strings.ReplaceAll(f.file, `\`, "/")
		// A file with another ending comes from a "//line" comment.
		if !isAbsolute(file) || !strings.HasSuffix(file, ".go") || closureName.MatchString(f.function) {
			continue
		}
		found := b.build.locate(f.pkg, file)
		if found.kind != kindApp || !found.hasFolder {
			continue
		}
		if folder, ok := cutFolder(path.Dir(file), found.folder); ok {
			b.modules.add(found.module, folder)
		}
	}
}

func (m *moduleFolders) add(module, folder string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.folders == nil {
		m.folders = map[string]string{}
	}
	if m.folders[module] == "" {
		m.folders[module] = folder
	}
}

// find gives the package of a file. The longest folder wins, because a module can be inside
// another one.
func (m *moduleFolders) find(file string) (pkg string, ok bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	longest := ""
	for module, folder := range m.folders {
		if rest, isInside := strings.CutPrefix(file, folder+"/"); isInside && len(folder) >= len(longest) {
			longest, pkg, ok = folder, path.Join(module, path.Dir(rest)), true
		}
	}
	return pkg, ok
}

// cutFolder removes the folder of a package from the end of a path.
func cutFolder(full, folder string) (string, bool) {
	if folder == "" {
		return full, true
	}
	return strings.CutSuffix(full, "/"+folder)
}

// closurePackage gives the true package of a closure. The second result is false when the name has
// the wrong package and the file does not tell the true one.
func (b *stackBuilder) closurePackage(f *frame) (pkg string, isKnown bool) {
	file := strings.ReplaceAll(f.file, `\`, "/")
	named := b.build.locate(f.pkg, file)
	owner, ok := b.filePackage(file)
	if !ok {
		if named.kind == kindApp && named.hasFolder && isAbsolute(file) {
			_, ok = cutFolder(path.Dir(file), named.folder)
			return f.pkg, ok
		}
		return f.pkg, true
	}
	switch own := b.build.locate(owner, file); {
	case own.kind == named.kind && own.module == named.module && own.folder == named.folder:
		// The standard library has functions with the name of another package, for example the code
		// of maps, which has the package runtime.
		return f.pkg, true
	case owner == b.build.mainPackage:
		return "main", true
	default:
		return owner, true
	}
}

// filePackage finds the package of a source file.
func (b *stackBuilder) filePackage(file string) (pkg string, ok bool) {
	if !b.build.isKnown {
		return "", false
	}
	if !isAbsolute(file) {
		return trimmedPackage(file, b.build.standard)
	}
	if rest, isStandard := strings.CutPrefix(file, b.build.standard); isStandard && b.build.standard != "" {
		return path.Dir(rest), true
	}
	for _, module := range b.build.modules {
		if module.isLocal {
			continue
		}
		if _, rest, found := strings.Cut(file, "/"+module.cache+"/"); found {
			return path.Join(module.path, path.Dir(rest)), true
		}
	}
	if index := strings.LastIndex(file, "/vendor/"); index >= 0 {
		pkg = path.Dir(file[index+len("/vendor/"):])
		if b.build.locate(pkg, "").kind == kindDependency {
			return pkg, true
		}
	}
	return b.modules.find(file)
}

// trimmedPackage reads a file name of a build with -trimpath: <package>/<file>, or
// <module>@<version>/<folder>/<file>.
func trimmedPackage(file, standard string) (pkg string, ok bool) {
	folder := path.Dir(file)
	if standard != "" || strings.HasPrefix(folder, ".") || folder == commandLine {
		return "", false
	}
	module, rest, isVersion := strings.Cut(folder, "@")
	if !isVersion {
		return folder, true
	}
	_, inner, _ := strings.Cut(rest, "/")
	return path.Join(module, inner), true
}
