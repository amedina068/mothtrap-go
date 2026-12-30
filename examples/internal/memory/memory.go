// Package memory helps the tests of the examples to read the events.
package memory

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amedina068/mothtrap-go"
)

// Start starts the SDK with a transport that keeps the events. The result reads them.
func Start(t *testing.T) func() []mothtrap.Event {
	t.Helper()
	transport := &mothtrap.MemoryTransport{}
	if err := mothtrap.Init(mothtrap.Options{Transport: transport}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mothtrap.Close() })
	return func() []mothtrap.Event {
		if !mothtrap.Flush(20 * time.Second) {
			t.Fatal("the flush did not end")
		}
		return transport.Events()
	}
}

// At reads a value of an event, for example "exceptions.0.type".
func At(event any, path string) any {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	var value any
	if err = json.Unmarshal(data, &value); err != nil {
		return err
	}
	for part := range strings.SplitSeq(path, ".") {
		switch typed := value.(type) {
		case map[string]any:
			value = typed[part]
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index >= len(typed) {
				return nil
			}
			value = typed[index]
		default:
			return nil
		}
	}
	return value
}

// Expect compares the values of an event.
func Expect(t *testing.T, event mothtrap.Event, want map[string]any) {
	t.Helper()
	for path, value := range want {
		if got := At(event, path); got != value {
			t.Errorf("%s is %#v, want %#v", path, got, value)
		}
	}
}
