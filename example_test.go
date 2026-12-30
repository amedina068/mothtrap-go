package mothtrap_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/amedina068/mothtrap-go"
)

// show sends the events of an example to a memory transport, and prints the given fields.
func show(events []mothtrap.Event, fields ...string) {
	for _, event := range events {
		for _, field := range fields {
			fmt.Printf("%s: %v\n", field, event[field])
		}
	}
}

func Example() {
	// A MemoryTransport keeps the events, so this example needs no server.
	memory := &mothtrap.MemoryTransport{}
	if err := mothtrap.Init(mothtrap.Options{Environment: "production", Transport: memory}); err != nil {
		fmt.Println(err)
	}
	defer mothtrap.Close()
	defer mothtrap.Recover()

	ctx := mothtrap.NewIsolationScope(context.Background())
	mothtrap.SetTag(ctx, "tenant", "acme")
	mothtrap.CaptureError(ctx, errors.New("the payment failed"))

	mothtrap.Flush(time.Minute)
	show(memory.Events(), "level", "environment", "tags")
	// Output:
	// level: error
	// environment: production
	// tags: map[tenant:acme]
}

func ExampleInit() {
	// A wrong configuration turns the SDK off. The app can continue.
	err := mothtrap.Init(mothtrap.Options{URL: "http://errors.example.com", Key: "mts_0123456789abcdef0123456789abcdef"})
	fmt.Println(err != nil)
	fmt.Println(mothtrap.CaptureError(context.Background(), errors.New("no event")) == "")
	// Output:
	// true
	// true
}

func ExampleCaptureMessageWith() {
	memory := &mothtrap.MemoryTransport{}
	_ = mothtrap.Init(mothtrap.Options{Transport: memory})
	defer mothtrap.Close()

	mothtrap.CaptureMessageWith(context.Background(), "Order {order} failed", mothtrap.LevelWarning, map[string]any{"order": 42})

	mothtrap.Flush(time.Minute)
	message := memory.Events()[0]["message"].(map[string]any)
	fmt.Println(message["formatted"])
	fmt.Println(message["template"])
	// Output:
	// Order 42 failed
	// Order {order} failed
}

func ExampleNewScope() {
	memory := &mothtrap.MemoryTransport{}
	_ = mothtrap.Init(mothtrap.Options{Transport: memory})
	defer mothtrap.Close()

	ctx := mothtrap.NewIsolationScope(context.Background())
	mothtrap.SetTag(ctx, "tenant", "acme")
	// The new context has a copy of the scope. The change does not reach ctx.
	payment := mothtrap.NewScope(ctx)
	mothtrap.SetTag(payment, "provider", "one")
	mothtrap.CaptureMessage(payment, "slow", mothtrap.LevelWarning)
	mothtrap.CaptureMessage(ctx, "done", mothtrap.LevelInfo)

	mothtrap.Flush(time.Minute)
	show(memory.Events(), "tags")
	// Output:
	// tags: map[provider:one tenant:acme]
	// tags: map[tenant:acme]
}

func ExampleHandler() {
	memory := &mothtrap.MemoryTransport{}
	_ = mothtrap.Init(mothtrap.Options{Transport: memory})
	defer mothtrap.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		mothtrap.CaptureError(r.Context(), errors.New("no database"))
		http.Error(w, "Try again later.", http.StatusServiceUnavailable)
	})
	mothtrap.Handler(mux).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/orders/7", nil))

	mothtrap.Flush(time.Minute)
	show(memory.Events(), "transaction")
	// Output:
	// transaction: GET /orders/{id}
}

func ExampleNewSlogHandler() {
	memory := &mothtrap.MemoryTransport{}
	_ = mothtrap.Init(mothtrap.Options{Transport: memory})
	defer mothtrap.Close()

	// Give your own handler as the first argument, for example a slog.JSONHandler.
	logger := slog.New(mothtrap.NewSlogHandler(nil, nil))
	logger.Error("the payment failed", "error", errors.New("no money"), "order", 42)

	mothtrap.Flush(time.Minute)
	show(memory.Events(), "level", "extra")
	// Output:
	// level: error
	// extra: map[order:42]
}

func ExampleGo() {
	done := make(chan struct{})
	mothtrap.Go(context.Background(), func(ctx context.Context) {
		defer close(done)
		mothtrap.AddBreadcrumb(ctx, mothtrap.Breadcrumb{Message: "the job starts"})
	})
	<-done
	// Output:
}
