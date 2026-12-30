package mothtrap

import (
	"runtime"
	"sync"
)

var systemNames = map[string]string{"linux": "Linux", "darwin": "Darwin", "windows": "Windows"}

var systemVersion = sync.OnceValue(func() (version string) {
	defer func() { _ = recover() }()
	return readSystemVersion()
})

// operatingSystem gives the context "os".
func operatingSystem() map[string]any {
	name := systemNames[runtime.GOOS]
	if name == "" {
		name = runtime.GOOS
	}
	out := map[string]any{"name": name}
	if version := systemVersion(); version != "" {
		out["version"] = version
	}
	return out
}
