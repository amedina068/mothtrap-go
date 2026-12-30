package mothtrap

import (
	"context"
	"encoding/json"
	"sync"
)

// Item is one item of a batch, in the form of the protocol.
type Item struct {
	// Type is "event".
	Type string `json:"type"`
	// ID is the id of the event. The server ignores a second item with the same id.
	ID string `json:"id"`
	// Data is the event as JSON.
	Data json.RawMessage `json:"data"`
}

// Transport sends the batches of the SDK. The SDK calls it from one goroutine. When Send returns
// an error, the SDK drops the items and writes one log line.
type Transport interface {
	Send(ctx context.Context, items []Item) error
}

// MemoryTransport keeps the items in memory. Use it in the tests of an app. Its zero value works.
type MemoryTransport struct {
	mutex sync.Mutex
	items []Item
}

// Send keeps the items.
func (m *MemoryTransport) Send(_ context.Context, items []Item) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.items = append(m.items, items...)
	return nil
}

// Events gives the events in the order of the captures. Call [Flush] before it. Each call gives
// new copies.
func (m *MemoryTransport) Events() []Event {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	var out []Event
	for _, item := range m.items {
		var event Event
		if item.Type == itemEvent && json.Unmarshal(item.Data, &event) == nil {
			out = append(out, event)
		}
	}
	return out
}

// Reset removes the items.
func (m *MemoryTransport) Reset() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.items = nil
}
