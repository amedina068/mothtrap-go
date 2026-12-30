package mothtrap

import (
	"bytes"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	// The newest and the oldest frames of a long stack that go out, as the server keeps them.
	newestFrames = 200
	oldestFrames = 50

	maxFunction = 1024
	maxModule   = 256
	maxFile     = 1024
	maxLine     = 1024
)

// frame is one call of a stack, before the form of the protocol.
type frame struct {
	pkg, function, file string
	line                int
}

// stackBuilder makes the frames of the protocol from the frames of the Go runtime.
type stackBuilder struct {
	build            *buildInfo
	root             string
	include, exclude []inAppRule
	contextLines     int
	sources          sourceCache
	modules          moduleFolders
}

func newStackBuilder(o *Options, build *buildInfo) *stackBuilder {
	builder := &stackBuilder{build: build, contextLines: o.ContextLines}
	if o.ProjectRoot != "" {
		builder.root = strings.TrimSuffix(absoluteRoot(o.ProjectRoot), "/") + "/"
	}
	builder.include = inAppRules(o.InAppInclude)
	builder.exclude = inAppRules(o.InAppExclude)
	return builder
}

// absoluteRoot gives the full path of the option ProjectRoot, with slashes. The folder can be one of the
// computer that built the program. So a full path of another operating system stays as it is.
func absoluteRoot(root string) string {
	if isAbsolute(root) {
		return path.Clean(filepath.ToSlash(root))
	}
	full, err := filepath.Abs(root)
	if err != nil {
		return path.Clean(filepath.ToSlash(root))
	}
	return filepath.ToSlash(full)
}

// callers reads the stack of the goroutine, with the newest call first.
func callers() []uintptr {
	pcs := make([]uintptr, 128)
	for {
		count := runtime.Callers(2, pcs)
		if count < len(pcs) || len(pcs) >= 1<<16 {
			return pcs[:count]
		}
		pcs = make([]uintptr, len(pcs)*4)
	}
}

func readFrames(pcs []uintptr) []frame {
	if len(pcs) == 0 {
		return nil
	}
	out := make([]frame, 0, len(pcs))
	for frames := runtime.CallersFrames(pcs); ; {
		found, more := frames.Next()
		if found.Function != "" || found.File != "" {
			pkg, function := splitSymbol(found.Function)
			out = append(out, frame{pkg, function, found.File, found.Line})
		}
		if !more {
			return out
		}
	}
}

// splitSymbol splits a name such as "example.com/shop/orders.(*Server).handle.func1" into the
// package path and the name in the package.
func splitSymbol(symbol string) (pkg, function string) {
	// The type arguments of a generic function can have a "/".
	head, _, _ := strings.Cut(symbol, "[")
	start := strings.LastIndexByte(head, '/') + 1
	dot := strings.IndexByte(head[start:], '.')
	if dot < 0 {
		return "", symbol
	}
	pkg, function = symbol[:start+dot], symbol[start+dot+1:]
	// The linker escapes a dot in the last part of the path: "gopkg.in/yaml%2ev3".
	if strings.Contains(pkg, "%") {
		if clean, err := url.PathUnescape(pkg); err == nil {
			pkg = clean
		}
	}
	return pkg, function
}

// ginPath is the adapter for Gin, a module of its own.
const ginPath = modulePath + "/gin"

// isOfSDK reports if a frame is of this SDK. The tests of the SDK are code of an app.
func (f *frame) isOfSDK() bool {
	if f.pkg != modulePath && f.pkg != ginPath && !strings.HasPrefix(f.pkg, modulePath+"/internal/") {
		return false
	}
	return !strings.HasSuffix(f.file, "_test.go")
}

func (f *frame) isOfRuntime() bool {
	return f.pkg == "runtime" || strings.HasPrefix(f.pkg, "internal/runtime/")
}

func (f *frame) isPanicCall() bool {
	return f.pkg == "runtime" && f.function == "gopanic"
}

// appFrames removes the frames of the SDK that are newer than the code of the app, and the start
// of the goroutine, which is the same in each stack.
func appFrames(frames []frame) []frame {
	for len(frames) > 0 && frames[0].isOfSDK() {
		frames = frames[1:]
	}
	for len(frames) > 0 {
		last := frames[len(frames)-1]
		if last.pkg != "runtime" || last.function != "goexit" && last.function != "main" {
			break
		}
		frames = frames[:len(frames)-1]
	}
	return frames
}

// isFromAdapter reports if an adapter captured an error after the code of the app returned. Then
// the stack has no frame that tells where the error comes from.
func isFromAdapter(frames []frame) bool {
	for index := range frames {
		if !frames[index].isOfSDK() {
			return false
		}
		if frames[index].pkg == ginPath {
			return true
		}
	}
	return false
}

// panicFrames gives the stack of the code that started the panic. The second result is true when
// the SDK started this panic again after it handled the first one.
func panicFrames(frames []frame) ([]frame, bool) {
	isRepeat, isFound := false, false
	for {
		index := 0
		for index < len(frames) && !frames[index].isPanicCall() {
			index++
		}
		if index == len(frames) {
			// The app gave a value to CapturePanic after the end of the panic.
			break
		}
		isFound = true
		frames = frames[index+1:]
		for len(frames) > 0 && frames[0].isOfRuntime() {
			frames = frames[1:]
		}
		if len(frames) == 0 || !frames[0].isOfSDK() {
			break
		}
		isRepeat = true
	}
	if !isFound {
		return appFrames(frames), false
	}
	return appFrames(frames), isRepeat
}

// wire gives the frames the form of the protocol.
func (b *stackBuilder) wire(frames []frame) []any {
	b.learn(frames)
	if len(frames) > newestFrames+oldestFrames {
		short := make([]frame, 0, newestFrames+oldestFrames)
		short = append(short, frames[:newestFrames]...)
		frames = append(short, frames[len(frames)-oldestFrames:]...)
	}
	out := make([]any, len(frames))
	for index := range frames {
		out[index] = b.frame(&frames[index])
	}
	return out
}

func (b *stackBuilder) frame(f *frame) map[string]any {
	isKnown := true
	if closureName.MatchString(f.function) {
		own := *f
		own.pkg, isKnown = b.closurePackage(f)
		f = &own
	}
	file, realPath, kind := b.path(f)
	if !isKnown && kind == kindApp && !b.isInRoot(realPath) {
		file = b.looseFile(realPath)
	}
	out := map[string]any{"file": cut(file, maxFile)}
	if f.function != "" {
		out["function"] = cut(f.function, maxFunction)
	}
	if f.pkg != "" {
		out["module"] = cut(f.pkg, maxModule)
	}
	if realPath != "" {
		out["abs_path"] = cut(realPath, maxFile)
	}
	inApp, isRule := b.inApp(f)
	if isRule {
		out["in_app"] = inApp
	}
	if f.line < 1 {
		return out
	}
	out["line"] = f.line
	// With no rule, the SDK sends no in_app, because the server decides. It only reads no source
	// lines of a library.
	if (isRule && inApp) || (!isRule && kind == kindApp) {
		if context := b.context(f.file, f.line); context != nil {
			out["context"] = context
		}
	}
	return out
}

// path gives the file of a frame in the form that the server knows, and the real path of a file
// of the app.
func (b *stackBuilder) path(f *frame) (file, realPath string, kind packageKind) {
	full := strings.ReplaceAll(f.file, `\`, "/")
	name := path.Base(full)
	found := b.build.locate(f.pkg, full)
	switch found.kind {
	case kindStandard:
		// The file of a function can be in another package, for example in internal/runtime/maps.
		inner := path.Join(f.pkg, name)
		if rest, ok := strings.CutPrefix(full, b.build.standard); ok && !isAbsolute(rest) {
			inner = rest
		}
		return "$GOROOT/src/" + inner, "", kindStandard
	case kindDependency:
		return path.Join(found.module+"@"+found.version, found.folder, name), "", kindDependency
	case kindApp:
		if f.isOfSDK() {
			return sdkFile(f.pkg, name), "", kindDependency
		}
	}
	if isAbsolute(full) {
		realPath = full
		if b.isInRoot(full) {
			return full[len(b.root):], realPath, kindApp
		}
	}
	switch {
	case !found.hasFolder:
		file = b.looseFile(full)
	case found.module == b.build.main:
		file = path.Join(found.folder, name)
	default:
		// A module next to the main module. The name of the module tells the folders apart.
		file = path.Join(found.module, found.folder, name)
	}
	return file, realPath, kindApp
}

// sdkFile gives the file of a frame of the SDK in the form of a dependency. With a "replace" or a
// go.work file, the build information has no version of the SDK, but the SDK is not code of the app.
func sdkFile(pkg, name string) string {
	module := modulePath
	if pkg == ginPath {
		module = ginPath
	}
	folder, _ := cutModule(pkg, module)
	return path.Join(module+"@v"+Version, folder, name)
}

// isInRoot reports if a file is in the folder of the option ProjectRoot.
func (b *stackBuilder) isInRoot(file string) bool {
	return b.root != "" && strings.HasPrefix(file, b.root)
}

// looseFile gives the path of a file with no known module, for example with "go run main.go". It
// looks for the go.mod file, then for the current folder.
func (b *stackBuilder) looseFile(full string) string {
	if !isAbsolute(full) {
		return full
	}
	if root := b.sources.moduleRoot(path.Dir(full)); root != "" {
		return strings.TrimPrefix(strings.TrimPrefix(full, root), "/")
	}
	if folder, err := os.Getwd(); err == nil {
		if rest, ok := strings.CutPrefix(full, strings.TrimSuffix(filepath.ToSlash(folder), "/")+"/"); ok {
			return rest
		}
	}
	return path.Base(full)
}

// inAppRule is one entry of InAppInclude or InAppExclude.
type inAppRule struct {
	text   string
	isPath bool
}

func inAppRules(entries []string) []inAppRule {
	var out []inAppRule
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if isAbsolute(entry) || strings.HasPrefix(entry, ".") {
			if full, err := filepath.Abs(entry); err == nil && !isAbsolute(entry) {
				entry = full
			}
			out = append(out, inAppRule{strings.ReplaceAll(entry, `\`, "/"), true})
			continue
		}
		out = append(out, inAppRule{strings.TrimSuffix(entry, "/"), false})
	}
	return out
}

func (r inAppRule) matches(pkg, file string) bool {
	if r.isPath {
		return strings.HasPrefix(file, r.text)
	}
	_, ok := cutModule(pkg, r.text)
	return ok
}

// inApp gives the value of the rules of the app. An exclude entry wins over an include entry.
func (b *stackBuilder) inApp(f *frame) (inApp, isRule bool) {
	if len(b.include) == 0 && len(b.exclude) == 0 {
		return false, false
	}
	file := strings.ReplaceAll(f.file, `\`, "/")
	names := []string{f.pkg}
	if f.pkg == "main" && b.build.mainPackage != "" {
		names = append(names, b.build.mainPackage)
	}
	matches := func(rules []inAppRule) bool {
		for _, rule := range rules {
			for _, name := range names {
				if rule.matches(name, file) {
					return true
				}
			}
		}
		return false
	}
	if matches(b.exclude) {
		return false, true
	}
	if matches(b.include) {
		return true, true
	}
	return false, false
}

// context gives the source lines around a line, when the file is on the disk.
func (b *stackBuilder) context(file string, line int) map[string]any {
	if b.contextLines <= 0 || !isAbsolute(file) {
		return nil
	}
	lines := b.sources.lines(file)
	if line > len(lines) {
		return nil
	}
	out := map[string]any{"line": sourceLine(lines[line-1])}
	if before := lines[max(0, line-1-b.contextLines) : line-1]; len(before) > 0 {
		out["pre"] = sourceLines(before)
	}
	if after := lines[line:min(len(lines), line+b.contextLines)]; len(after) > 0 {
		out["post"] = sourceLines(after)
	}
	return out
}

func sourceLines(lines [][]byte) []any {
	out := make([]any, len(lines))
	for index, line := range lines {
		out[index] = sourceLine(line)
	}
	return out
}

func sourceLine(line []byte) string {
	return cutForScrub(string(bytes.TrimRight(line, "\r\n")), maxLine)
}

const (
	maxSources    = 64
	maxSourceSize = 2 << 20
)

// sourceCache keeps the source files that the SDK read. It also remembers the files that are not
// on the disk, so that a binary in a container does not look for them again.
type sourceCache struct {
	mutex sync.Mutex
	files map[string][][]byte
	roots map[string]string
}

func (c *sourceCache) lines(file string) [][]byte {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if lines, found := c.files[file]; found {
		return lines
	}
	if c.files == nil || len(c.files) >= maxSources {
		c.files = map[string][][]byte{}
	}
	lines := readSource(file)
	c.files[file] = lines
	return lines
}

func readSource(file string) [][]byte {
	info, err := os.Stat(filepath.FromSlash(file))
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSourceSize {
		return nil
	}
	handle, err := os.Open(filepath.FromSlash(file))
	if err != nil {
		return nil
	}
	defer func() { _ = handle.Close() }()
	data, err := io.ReadAll(io.LimitReader(handle, maxSourceSize))
	if err != nil {
		return nil
	}
	return bytes.SplitAfter(data, []byte("\n"))
}

// moduleRoot looks for the folder with the go.mod file.
func (c *sourceCache) moduleRoot(folder string) string {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if root, found := c.roots[folder]; found {
		return root
	}
	if c.roots == nil || len(c.roots) >= maxSources {
		c.roots = map[string]string{}
	}
	root := ""
	for current := folder; isAbsolute(current + "/"); current = path.Dir(current) {
		if info, err := os.Stat(filepath.FromSlash(current + "/go.mod")); err == nil && info.Mode().IsRegular() {
			root = current
			break
		}
		if path.Dir(current) == current {
			break
		}
	}
	c.roots[folder] = root
	return root
}
