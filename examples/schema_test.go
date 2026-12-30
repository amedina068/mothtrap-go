package examples

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amedina068/mothtrap-go"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaFile = "../.mothtrap-protocol/protocol/ingest-v1.schema.json"

// TestTheBatchesHaveTheFormOfTheProtocol compares real batches with the JSON Schema of the protocol.
func TestTheBatchesHaveTheFormOfTheProtocol(t *testing.T) {
	if _, err := os.Stat(schemaFile); err != nil {
		t.Skip("run scripts/fetch-protocol.sh first")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	schema, err := compiler.Compile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	var mutex sync.Mutex
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mutex.Lock()
		bodies = append(bodies, string(data))
		mutex.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"protocol":"1.4","accepted":1,"rejected":0,"items":[]}`)
	}))
	defer server.Close()
	if err := mothtrap.Init(mothtrap.Options{
		URL: server.URL, Key: "mts_0123456789abcdef0123456789abcdef", DisableCompression: true, SendErrorFields: true,
		RequestBody: mothtrap.RequestBodyAlways, SendUserEmail: true, SendUserName: true, AttachStacktrace: true,
		Dist: strings.Repeat("d", 100), Release: strings.Repeat("r", 300), Environment: strings.Repeat("e", 100),
	}); err != nil {
		t.Fatal(err)
	}
	defer mothtrap.Close()
	captureEverything()
	if !mothtrap.Flush(20 * time.Second) {
		t.Fatal("the flush did not end")
	}
	mutex.Lock()
	defer mutex.Unlock()
	count := 0
	for _, body := range bodies {
		value, err := jsonschema.UnmarshalJSON(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		count += len(value.(map[string]any)["items"].([]any))
		if err = schema.Validate(value); err != nil {
			t.Error(err)
		}
	}
	if count != 8 {
		t.Errorf("the server got %d events, want 8", count)
	}
}

type failure struct {
	Code    int
	Details map[string]any
	Ratio   float64
	Moment  time.Time
}

func (failure) Error() string { return strings.Repeat("the payment failed ", 1000) }

// captureEverything uses each part of the SDK, with values that are too long or have no JSON form.
func captureEverything() {
	long := strings.Repeat("ñ", 9000)
	own := failure{7, map[string]any{"a": []any{1, nil, math.NaN(), make(chan int)}}, math.Inf(1), time.Now()}
	handler := mothtrap.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		_, _ = io.ReadAll(r.Body)
		for index := range 60 {
			mothtrap.AddBreadcrumb(ctx, mothtrap.Breadcrumb{
				Message: long, Category: long, Type: "a new type", Level: "a new level",
				Data: map[string]any{"index": index, "value": own},
			})
		}
		mothtrap.SetTags(ctx, map[string]string{long: long, "": "", "a": "b"})
		mothtrap.SetContext(ctx, "order", map[string]any{"id": math.MaxInt64, "own": own, "text": "\x00\xff"})
		mothtrap.SetExtra(ctx, long, own)
		mothtrap.SetFingerprint(ctx, long, "{{ default }}")
		mothtrap.CaptureError(ctx, fmt.Errorf("order: %w", errors.Join(own, errors.New("second"), io.EOF)))
		mothtrap.CaptureMessage(ctx, long, mothtrap.LevelFatal)
		mothtrap.CaptureMessageWith(ctx, "Order {id} "+long, "no level", map[string]any{"id": own})
		logger := slog.New(mothtrap.NewSlogHandler(nil, nil))
		logger.ErrorContext(ctx, long, "error", own, slog.Group("g", "a", 1))
		logger.ErrorContext(ctx, "")
		mothtrap.CaptureEvent(ctx, mothtrap.Event{
			"message": "text", "level": 7, "user": "ana", "tags": []any{1}, "request": map[string]any{"method": 1}, "exceptions": "x",
			"logger": long, "unknown": true, "breadcrumbs": []any{map[string]any{"message": 1}, 2},
		})
		panic(own)
	}), mothtrap.HandlerOptions{User: func(*http.Request) mothtrap.User {
		return mothtrap.User{ID: long, Email: "ana@example.com", Username: long, Name: long, IPAddress: "no address", Data: map[string]any{"a": own}}
	}})
	r := httptest.NewRequest(http.MethodPost, "/orders?"+strings.Repeat("a=b&c[]=d&", 300), strings.NewReader(`{"a":[1,{"b":null}]}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	func() {
		defer func() { _ = recover() }()
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}()
	mothtrap.CaptureEvent(context.Background(), mothtrap.Event{"exceptions": []any{map[string]any{"type": 1, "frames": "x", "mechanism": map[string]any{"handled": true}}, 7}})
}
