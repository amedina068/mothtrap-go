package mothtrapgin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amedina068/mothtrap-go"
	"github.com/gin-gonic/gin"
)

func start(t *testing.T, options mothtrap.Options) *mothtrap.MemoryTransport {
	t.Helper()
	gin.SetMode(gin.TestMode)
	memory := &mothtrap.MemoryTransport{}
	options.Transport = memory
	if err := mothtrap.Init(options); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mothtrap.Close() })
	return memory
}

func events(t *testing.T, memory *mothtrap.MemoryTransport, count int) []mothtrap.Event {
	t.Helper()
	if !mothtrap.Flush(20 * time.Second) {
		t.Fatal("the flush did not end")
	}
	found := memory.Events()
	if len(found) != count {
		t.Fatalf("got %d events, want %d", len(found), count)
	}
	return found
}

// at reads a value of an event, for example "exceptions.0.type".
func at(event any, path string) any {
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

func expect(t *testing.T, event mothtrap.Event, want map[string]any) {
	t.Helper()
	for path, value := range want {
		if got := at(event, path); !reflect.DeepEqual(got, value) {
			t.Errorf("%s is %#v, want %#v", path, got, value)
		}
	}
}

func router(options Options) *gin.Engine {
	engine := gin.New()
	engine.Use(gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, _ any) {
		c.AbortWithStatus(http.StatusInternalServerError)
	}), NewMiddleware(options))
	return engine
}

func call(engine http.Handler, method, target string) int {
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(method, target, strings.NewReader(`{"a":1}`)))
	return recorder.Code
}

func failingRoute(*gin.Context) { panic("no database") }

func TestAPanic(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{})
	engine.POST("/orders/:id", failingRoute)
	if code := call(engine, http.MethodPost, "/orders/7?page=2"); code != 500 {
		t.Errorf("the answer is %d", code)
	}
	expect(t, events(t, memory, 1)[0], map[string]any{
		"level": "error", "transaction": "POST /orders/:id", "request.method": "POST", "request.url": "http://example.com/orders/7",
		"request.query.page": "2", "user.ip_address": "192.0.2.1", "exceptions.0.type": "panic", "exceptions.0.message": "no database",
		"exceptions.0.mechanism.type": "panic", "exceptions.0.mechanism.handled": false,
		"exceptions.0.frames.0.function": "failingRoute", "contexts.framework.name": "gin", "contexts.framework.version": gin.Version,
		"contexts.framework.route_uri": "/orders/:id",
		"contexts.framework.action":    "github.com/amedina068/mothtrap-go/gin.failingRoute",
		"exceptions.0.frames.1.module": "github.com/gin-gonic/gin",
		"exceptions.0.frames.1.file":   "github.com/gin-gonic/gin@" + gin.Version + "/context.go",
	})
}

type stockError struct{ Item string }

func (stockError) Error() string { return "no stock" }

func TestTheErrorsOfTheContext(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{})
	engine.GET("/orders", func(c *gin.Context) {
		mothtrap.SetTag(c, "shop", "mx")
		captured := errors.New("captured in the handler")
		mothtrap.CaptureError(c, captured)
		_ = c.Error(captured)
		_ = c.Error(fmt.Errorf("order 7: %w", stockError{"pen"}))
		_ = c.Error(errors.New("a wrong request")).SetType(gin.ErrorTypeBind)
		c.Status(http.StatusConflict)
	})
	if code := call(engine, http.MethodGet, "/orders"); code != http.StatusConflict {
		t.Errorf("the answer is %d", code)
	}
	found := events(t, memory, 2)
	expect(t, found[0], map[string]any{"exceptions.0.message": "captured in the handler", "tags.shop": "mx"})
	expect(t, found[1], map[string]any{
		"exceptions.0.message": "order 7: no stock", "exceptions.0.frames": nil, "exceptions.0.mechanism.handled": true,
		"exceptions.1.type": "stockError", "tags.shop": "mx", "transaction": "GET /orders",
	})
}

func TestTheErrorsOfAPanic(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{})
	engine.GET("/", func(c *gin.Context) {
		_ = c.Error(errors.New("first"))
		panic("second")
	})
	call(engine, http.MethodGet, "/")
	found := events(t, memory, 2)
	expect(t, found[0], map[string]any{"exceptions.0.message": "first"})
	expect(t, found[1], map[string]any{"exceptions.0.message": "second"})
}

func TestTheOptions(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{
		User: func(c *gin.Context) mothtrap.User {
			return mothtrap.User{ID: c.GetString("user"), Email: "ana@example.com"}
		},
		Transaction: func(c *gin.Context) string {
			if c.FullPath() == "" {
				return "no route"
			}
			return ""
		},
		ClientIP: func(c *gin.Context) string { return c.GetHeader("X-Real-Ip") },
	})
	engine.Use(func(c *gin.Context) { c.Set("user", "42") })
	engine.GET("/a", failingRoute)
	engine.NoRoute(failingRoute)
	request := httptest.NewRequest(http.MethodGet, "/a", nil)
	request.Header.Set("X-Real-Ip", "203.0.113.9")
	engine.ServeHTTP(httptest.NewRecorder(), request)
	call(engine, http.MethodGet, "/missing")
	found := events(t, memory, 2)
	expect(t, found[0], map[string]any{
		"user": map[string]any{"id": "42", "ip_address": "203.0.113.9"}, "transaction": "GET /a",
	})
	expect(t, found[1], map[string]any{"user": map[string]any{"id": "42"}, "transaction": "no route"})
}

func TestAPanicWithTheHandlerOfTheCore(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{})
	engine.GET("/a", failingRoute)
	if code := call(mothtrap.Handler(engine), http.MethodGet, "/a"); code != 500 {
		t.Errorf("the answer is %d", code)
	}
	expect(t, events(t, memory, 1)[0], map[string]any{"transaction": "GET /a", "contexts.framework.name": "gin"})
}

func TestTheAdapterBeforeInit(t *testing.T) {
	mothtrap.Close()
	engine := router(Options{})
	engine.GET("/a", failingRoute)
	engine.GET("/b", func(c *gin.Context) { _ = c.Error(errors.New("x")) })
	if first, second := call(engine, http.MethodGet, "/a"), call(engine, http.MethodGet, "/b"); first != 500 || second != 200 {
		t.Errorf("the answers are %d and %d", first, second)
	}
}

func TestRequestsAtTheSameTime(t *testing.T) {
	memory := start(t, mothtrap.Options{})
	engine := router(Options{User: func(c *gin.Context) mothtrap.User { return mothtrap.User{ID: c.Param("id")} }})
	var late sync.WaitGroup
	engine.GET("/users/:id", func(c *gin.Context) {
		mothtrap.SetTag(c, "id", c.Param("id"))
		ctx := c.Request.Context()
		// This goroutine lives longer than the request.
		late.Go(func() { mothtrap.CaptureMessage(ctx, "late", mothtrap.LevelInfo) })
		mothtrap.CaptureError(c, errors.New("no money"))
	})
	var group sync.WaitGroup
	for user := range 6 {
		group.Go(func() {
			for range 5 {
				call(engine, http.MethodGet, fmt.Sprint("/users/", user))
			}
		})
	}
	group.Wait()
	late.Wait()
	for _, event := range events(t, memory, 60) {
		id := at(event, "tags.id")
		if at(event, "request.url") != fmt.Sprint("http://example.com/users/", id) || at(event, "transaction") != "GET /users/:id" {
			t.Fatalf("the event of the user %v has the request %v", id, at(event, "request.url"))
		}
		if user := at(event, "user.id"); user != nil && user != id {
			t.Fatalf("the user is %v, want %v", user, id)
		}
	}
	if mothtrap.LastEventID(context.Background()) != "" {
		t.Error("a request changed the global scope")
	}
}
