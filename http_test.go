package mothtrap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// serve runs one request through a handler and catches its panic.
func serve(handler http.Handler, r *http.Request) (recorder *httptest.ResponseRecorder, value any) {
	recorder = httptest.NewRecorder()
	defer func() { value = recover() }()
	handler.ServeHTTP(recorder, r)
	return recorder, nil
}

func fail(writer http.ResponseWriter, r *http.Request) {
	CaptureError(r.Context(), errors.New("no money"))
	writer.WriteHeader(http.StatusInternalServerError)
}

func TestTheRequestOfAnEvent(t *testing.T) {
	memory := start(t, Options{RequestHeaders: []string{"x-shop"}})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /orders/{id}", func(writer http.ResponseWriter, r *http.Request) {
		SetUser(r.Context(), User{ID: "42"})
		AddBreadcrumb(r.Context(), Breadcrumb{Message: "step"})
		fail(writer, r)
	})
	r := httptest.NewRequest(http.MethodPost, "http://shop.example/orders/a%2Fb?page=2&tag=x&tag=y&password=hunter2", strings.NewReader(`{"a":1}`))
	for name, value := range map[string]string{
		"Content-Type": "application/json", "User-Agent": "test", "X-Request-Id": "r1", "X-Shop": "mx", "Cookie": "a=b",
		"Authorization": "Bearer hunter2", "X-Other": "x", "X-Forwarded-For": "203.0.113.9",
		"Traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	} {
		r.Header.Set(name, value)
	}
	r.RemoteAddr = "192.0.2.7:4711"
	recorder, value := serve(Handler(mux), r)
	if recorder.Code != 500 || value != nil {
		t.Errorf("the answer is %d and the panic %v", recorder.Code, value)
	}
	CaptureMessage(background, "after", LevelInfo)
	found := events(t, memory)
	expect(t, found[0], map[string]any{
		"transaction": "POST /orders/{id}", "request.method": "POST", "request.url": "http://shop.example/orders/a%2Fb",
		"request.query.page": "2", "request.query.tag": []any{"x", "y"}, "request.query.password": filtered,
		"request.headers": map[string]any{
			"Content-Type": "application/json", "User-Agent": "test", "X-Request-Id": "r1", "X-Shop": "mx", "Host": "shop.example",
		},
		"request.body": nil, "request.body_omitted": "policy", "user.id": "42", "user.ip_address": "192.0.2.7",
		"trace.trace_id": "0af7651916cd43dd8448eb211c80319c", "trace.parent_span_id": "b7ad6b7169203331",
		"breadcrumbs.0.message": "step",
	})
	expect(t, found[1], map[string]any{"request": nil, "user": nil, "breadcrumbs": nil, "transaction": nil})
}

func TestPatterns(t *testing.T) {
	for pattern, want := range map[string]string{
		"": "", "GET /a/{id}": "GET /a/{id}", "/static/": "PUT /static/", "shop.example/a": "PUT shop.example/a",
		"POST shop.example/a": "POST shop.example/a",
	} {
		if got := patternName(&http.Request{Method: "put", Pattern: pattern}); got != want {
			t.Errorf("%q gives %q, want %q", pattern, got, want)
		}
	}
}

func TestAPanicOfAHandler(t *testing.T) {
	memory := start(t, Options{})
	failure := errors.New("no database")
	for _, value := range []any{failure, "a text", http.ErrAbortHandler} {
		handler := Handler(Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(value) })))
		if _, got := serve(handler, httptest.NewRequest(http.MethodGet, "/", nil)); got != value {
			t.Errorf("got the panic %v, want %v", got, value)
		}
	}
	found := events(t, memory)
	if len(found) != 2 {
		t.Fatalf("got %d events", len(found))
	}
	expect(t, found[0], map[string]any{
		"level": "error", "exceptions.0.type": "error", "exceptions.0.message": "no database",
		"exceptions.0.mechanism.type": "panic", "exceptions.0.mechanism.handled": false,
		"exceptions.0.frames.0.function": "TestAPanicOfAHandler.func1", "request.method": "GET",
	})
	expect(t, found[1], map[string]any{"exceptions.0.type": "panic", "exceptions.0.message": "a text"})
}

func TestThePanicOfANestedHandlerGoesOutOnce(t *testing.T) {
	memory := start(t, Options{})
	// A new context hides the scope of the first handler from the second one.
	inner := Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("x") }))
	outer := Handler(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(writer, r.WithContext(context.Background()))
	}))
	if _, value := serve(outer, httptest.NewRequest(http.MethodGet, "/", nil)); value != "x" {
		t.Errorf("got the panic %v", value)
	}
	onlyEvent(t, memory)
}

func TestTheHandlerWithARealServer(t *testing.T) {
	memory := start(t, Options{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /panic", func(http.ResponseWriter, *http.Request) { panic("x") })
	mux.HandleFunc("GET /flush", func(writer http.ResponseWriter, _ *http.Request) {
		writer.(http.Flusher).Flush()
		_, _ = io.WriteString(writer, "ok")
	})
	mux.HandleFunc("GET /hijack", func(writer http.ResponseWriter, _ *http.Request) {
		connection, _, err := writer.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(connection, "HTTP/1.1 204 No Content\r\n\r\n")
		_ = connection.Close()
	})
	web := httptest.NewUnstartedServer(Handler(mux))
	web.Config.ErrorLog = log.New(io.Discard, "", 0)
	web.Start()
	defer web.Close()
	// Each request has its own connection. If the server closes a connection that the client uses again, the client
	// sends a GET a second time, and the second panic is a second event.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for path, want := range map[string]int{"/panic": 0, "/flush": 200, "/hijack": 204} {
		status := 0
		if response, err := client.Get(web.URL + path); err == nil {
			status = response.StatusCode
			_ = response.Body.Close()
		}
		if status != want {
			t.Errorf("%s gives %d, want %d", path, status, want)
		}
	}
	event := onlyEvent(t, memory)
	expect(t, event, map[string]any{"transaction": "GET /panic", "user.ip_address": "127.0.0.1"})
}

func TestTheRequestBody(t *testing.T) {
	const (
		jsonType = "application/json; charset=utf-8"
		formType = "application/x-www-form-urlencoded"
	)
	readAll := func(r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }
	large := `{"text":"` + strings.Repeat("x", 20<<10) + `"}`
	cases := map[string]struct {
		policy         RequestBodyPolicy
		kind, body     string
		read           func(*http.Request)
		want           any
		omitted        any
		hasUnknownSize bool
	}{
		"never":     {"", jsonType, `{"a":1}`, readAll, nil, "policy", false},
		"JSON":      {RequestBodySmall, jsonType, `{"a":1,"password":"hunter2"}`, readAll, map[string]any{"a": 1.0, "password": filtered}, nil, false},
		"a decoder": {RequestBodySmall, jsonType, `{"a":1}`, func(r *http.Request) { _ = json.NewDecoder(r.Body).Decode(&struct{}{}) }, map[string]any{"a": 1.0}, nil, false},
		"a form":    {RequestBodySmall, formType, "a=1&token=hunter2", func(r *http.Request) { _ = r.ParseForm() }, map[string]any{"a": "1", "token": filtered}, nil, false},
		"not JSON":  {RequestBodySmall, jsonType, `{"a":`, readAll, `{"a":`, nil, false},
		"too large": {RequestBodySmall, jsonType, large, readAll, nil, "too_large", false},
		"chunked":   {RequestBodySmall, jsonType, large, readAll, nil, "too_large", true},
		"not read":  {RequestBodyAlways, jsonType, `{"a":1}`, func(*http.Request) {}, nil, "not_read", false},
		"a file":    {RequestBodyAlways, "multipart/form-data; boundary=x", "--x--", readAll, nil, "binary", false},
		"an image":  {RequestBodyAlways, "image/png", "png", readAll, nil, "binary", false},
		"no body":   {RequestBodyAlways, "", "", readAll, nil, nil, false},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			memory := start(t, Options{RequestBody: test.policy})
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body))
			r.Header.Set("Content-Type", test.kind)
			if test.hasUnknownSize {
				r.ContentLength = -1
			}
			serve(Handler(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
				test.read(r)
				fail(writer, r)
			})), r)
			expect(t, onlyEvent(t, memory), map[string]any{"request.body": test.want, "request.body_omitted": test.omitted})
		})
	}
}

func TestTheUserOfARequest(t *testing.T) {
	handler := NewHandler(http.HandlerFunc(fail), HandlerOptions{
		User: func(r *http.Request) User {
			return User{ID: r.Header.Get("X-User"), Email: "ana@example.com", Username: "ana", Name: "Ana"}
		},
		Transaction: func(*http.Request) string { return "own name" },
		ClientIP:    func(r *http.Request) string { return r.Header.Get("X-Real-Ip") },
	})
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-User", "42")
	r.Header.Set("X-Real-Ip", "2001:db8::1")

	memory := start(t, Options{})
	serve(handler, r)
	expect(t, onlyEvent(t, memory), map[string]any{
		"user": map[string]any{"id": "42", "ip_address": "2001:db8::1"}, "transaction": "own name",
	})

	memory = start(t, Options{SendUserEmail: true, SendUserName: true, DisableUserIP: true})
	serve(handler, r)
	expect(t, onlyEvent(t, memory), map[string]any{
		"user": map[string]any{"id": "42", "email": "ana@example.com", "username": "ana", "name": "Ana"},
	})

	memory = start(t, Options{})
	r.Header.Set("X-User", "ana@example.com")
	r.Header.Set("X-Real-Ip", "unknown")
	serve(handler, r)
	expect(t, onlyEvent(t, memory), map[string]any{"user": nil})
}

func TestTheFunctionsOfAHandlerCanPanic(t *testing.T) {
	memory := start(t, Options{})
	broken := func(*http.Request) string { panic("x") }
	handler := NewHandler(http.HandlerFunc(fail), HandlerOptions{
		User: func(*http.Request) User { panic("x") }, Transaction: broken, ClientIP: broken,
	})
	if _, value := serve(handler, httptest.NewRequest(http.MethodGet, "/", nil)); value != nil {
		t.Errorf("got the panic %v", value)
	}
	expect(t, onlyEvent(t, memory), map[string]any{"transaction": nil, "user.ip_address": "192.0.2.1", "request.method": "GET"})
}

func TestARemovedUserStaysRemoved(t *testing.T) {
	memory := start(t, Options{})
	handler := NewHandler(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		SetUser(r.Context(), User{})
		fail(writer, r)
	}), HandlerOptions{User: func(*http.Request) User { return User{ID: "42"} }})
	serve(handler, httptest.NewRequest(http.MethodGet, "/", nil))
	expect(t, onlyEvent(t, memory), map[string]any{"user": map[string]any{"ip_address": "192.0.2.1"}})
}

func TestTheHandlerBeforeInit(t *testing.T) {
	Close()
	recorder, value := serve(Handler(http.HandlerFunc(fail)), httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != 500 || value != nil {
		t.Errorf("the answer is %d and the panic %v", recorder.Code, value)
	}
}

func TestRequestsAtTheSameTime(t *testing.T) {
	memory := start(t, Options{RequestBody: RequestBodySmall})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /orders/{id}", func(writer http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		SetUser(r.Context(), User{ID: id})
		var group sync.WaitGroup
		group.Go(func() { CaptureMessage(r.Context(), "in a goroutine", LevelInfo) })
		_, _ = io.Copy(io.Discard, r.Body)
		r.Header.Set("X-Request-Id", "changed")
		group.Wait()
		fail(writer, r)
	})
	web := httptest.NewServer(Handler(mux))
	defer web.Close()
	var group sync.WaitGroup
	for _, id := range []string{"1", "2", "3", "4", "5", "6"} {
		group.Go(func() {
			for range 5 {
				response, err := http.Post(web.URL+"/orders/"+id, "application/json", strings.NewReader(`{"id":"`+id+`"}`))
				if err != nil {
					t.Error(err)
					return
				}
				_ = response.Body.Close()
			}
		})
	}
	group.Wait()
	found := events(t, memory)
	if len(found) != 60 {
		t.Errorf("got %d events", len(found))
	}
	for _, event := range found {
		if id := at(event, "user.id"); at(event, "request.url") != web.URL+"/orders/"+id.(string) {
			t.Fatalf("the user %v has the request %v", id, at(event, "request.url"))
		}
	}
}

func TestClientAddress(t *testing.T) {
	for given, want := range map[string]string{
		"192.0.2.1:80": "192.0.2.1", "192.0.2.1": "192.0.2.1", "[2001:db8::1]:80": "2001:db8::1", "[fe80::1%eth0]:80": "fe80::1",
		"[::ffff:192.0.2.1]:80": "192.0.2.1", "@": "", "": "", "pipe": "",
	} {
		if got := clientAddress(given); got != want {
			t.Errorf("%q gives %q, want %q", given, got, want)
		}
	}
}

func BenchmarkCaptureError(b *testing.B) {
	start(b, Options{MaxQueueSize: 1 << 30, MaxQueueBytes: 1 << 40})
	failure := errors.New("no money")
	for b.Loop() {
		CaptureError(background, failure)
	}
}

func BenchmarkHandler(b *testing.B) {
	start(b, Options{})
	handler := Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewBufferString("GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: b\r\n\r\n")))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		handler.ServeHTTP(nil, r)
	}
}
