package chi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/amedina068/mothtrap-go"
	"github.com/amedina068/mothtrap-go/examples/internal/memory"
)

func TestTheRecipeForChi(t *testing.T) {
	events := memory.Start(t)
	recorder := httptest.NewRecorder()
	newRouter().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/orders/7", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Errorf("the answer is %d", recorder.Code)
	}
	found := events()
	if len(found) != 1 {
		t.Fatalf("got %d events", len(found))
	}
	memory.Expect(t, found[0], map[string]any{
		"transaction": "GET /orders/{id}", "exceptions.0.message": "no database", "tags.shop": "mx",
		"request.url": "http://example.com/orders/7", "exceptions.0.frames.0.function": "showOrder",
	})
	// This module has a "replace" for the SDK. The frame of the SDK is not code of the app.
	const sdk = "github.com/amedina068/mothtrap-go"
	frames, _ := memory.At(found[0], "exceptions.0.frames").([]any)
	index := slices.IndexFunc(frames, func(frame any) bool { return memory.At(frame, "module") == sdk })
	memory.Expect(t, found[0], map[string]any{
		fmt.Sprintf("exceptions.0.frames.%d.file", index):     sdk + "@v" + mothtrap.Version + "/http.go",
		fmt.Sprintf("exceptions.0.frames.%d.context", index):  nil,
		fmt.Sprintf("exceptions.0.frames.%d.abs_path", index): nil,
	})
}
