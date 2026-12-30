package mothtrap

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const testKey = "mts_0123456789abcdef0123456789abcdef"

// lines keeps the log lines of the SDK.
type lines struct {
	mutex sync.Mutex
	all   []string
}

func (l *lines) add(line string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.all = append(l.all, line)
}

func (l *lines) text() string {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return strings.Join(l.all, "\n")
}

func (l *lines) count(part string) int {
	return strings.Count(l.text(), part)
}

// start runs Init with a memory transport, and cleans the global state at the end of the test.
func start(t testing.TB, options Options) *MemoryTransport {
	t.Helper()
	memory := &MemoryTransport{}
	if options.Transport == nil {
		options.Transport = memory
	}
	launch(t, options)
	return memory
}

func launch(t testing.TB, options Options) {
	t.Helper()
	for _, name := range []string{"URL", "KEY", "ENVIRONMENT", "RELEASE", "ENABLED", "DEBUG"} {
		if found, ok := t.(*testing.T); ok {
			found.Setenv("MOTHTRAP_"+name, "")
		}
	}
	globalScope = newScope()
	if err := Init(options); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		Close()
		globalScope = newScope()
	})
}

func events(t testing.TB, memory *MemoryTransport) []Event {
	t.Helper()
	if !Flush(5 * time.Second) {
		t.Fatal("the flush did not end")
	}
	return memory.Events()
}

func onlyEvent(t testing.TB, memory *MemoryTransport) Event {
	t.Helper()
	found := events(t, memory)
	if len(found) != 1 {
		t.Fatalf("got %d events, want 1: %s", len(found), toJSON(found))
	}
	return found[0]
}

func toJSON(value any) string {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(data)
}

// at reads a path such as "exceptions.0.type" from an event.
func at(value any, path string) any {
	for part := range strings.SplitSeq(path, ".") {
		switch typed := value.(type) {
		case Event:
			value = typed[part]
		case map[string]any:
			value = typed[part]
		case []any:
			index := -1
			_, _ = fmt.Sscan(part, &index)
			if index < 0 {
				index += len(typed)
			}
			if index < 0 || index >= len(typed) {
				return nil
			}
			value = typed[index]
		default:
			return nil
		}
	}
	return value
}

func expect(t testing.TB, value any, wanted map[string]any) {
	t.Helper()
	for path, want := range wanted {
		if got := at(value, path); fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", want) {
			t.Errorf("%s is %#v, want %#v", path, got, want)
		}
	}
	if t.Failed() && os.Getenv("MOTHTRAP_TEST_EVENTS") != "" {
		t.Log(toJSON(value))
	}
}

// checkGoroutines makes sure that no goroutine of the SDK stays.
func checkGoroutines(t testing.TB) {
	t.Helper()
	var text string
	for range 100 {
		buffer := make([]byte, 1<<20)
		text = string(buffer[:runtime.Stack(buffer, true)])
		if !strings.Contains(text, "mothtrap.(*worker)") && !strings.Contains(text, "net/http.(*persistConn)") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("a goroutine of the SDK stays:\n%s", text)
}

var background = context.Background()

// withFreeStack calls a function that uses a nil pointer. The large variable makes the stack of the goroutine grow.
//
// On some computers with Windows, a nil pointer needs more stack than Go keeps for it, and the process stops:
// https://github.com/golang/go/issues/81238.
//
//go:noinline
func withFreeStack(function func()) byte {
	var space [64 << 10]byte
	space[len(os.Args)] = 1
	function()
	return space[len(os.Args)]
}
