package echo

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/amedina068/mothtrap-go/examples/internal/memory"
)

func TestTheRecipeForEcho(t *testing.T) {
	events := memory.Start(t)
	server := newServer()
	server.Logger.SetOutput(httptest.NewRecorder())
	for id, want := range map[string]int{"1": 500, "2": 500, "3": 502, "4": 404, "5": 204} {
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/orders/"+id, nil))
		if recorder.Code != want {
			t.Errorf("the order %s gives %d, want %d", id, recorder.Code, want)
		}
	}
	urls := map[any]any{}
	for _, event := range events() {
		memory.Expect(t, event, map[string]any{"transaction": "GET /orders/:id", "level": "error"})
		urls[memory.At(event, "request.url")] = memory.At(event, "exceptions.0.message")
	}
	for id, want := range map[string]any{
		"1": "no database", "2": "no money", "3": "code=502, message=the provider is down", "4": nil, "5": nil,
	} {
		if got := urls["http://example.com/orders/"+id]; got != want {
			t.Errorf("the event of the order %s is %v, want %v", id, got, want)
		}
	}
	if len(urls) != 3 {
		t.Errorf("got %d events", len(urls))
	}
}
