package mothtrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type paymentError struct {
	Code    string
	Order   int
	private string
}

func (e *paymentError) Error() string { return "the payment " + e.Code + " failed" }

type valueError struct{ Name string }

func (e valueError) Error() string { return "no " + e.Name }

func TestCaptureError(t *testing.T) {
	memory := start(t, Options{Release: "v1", Dist: "7", ServerName: "web-1", Tags: map[string]string{"region": "mx"}})
	id := CaptureError(background, &paymentError{Code: "E42", Order: 7})
	event := onlyEvent(t, memory)
	expect(t, event, map[string]any{
		"platform": "go", "level": "error", "environment": "production", "release": "v1", "dist": "7",
		"server_name": "web-1", "tags.region": "mx",
		"exceptions.0.type":              "paymentError",
		"exceptions.0.module":            modulePath,
		"exceptions.0.message":           "the payment E42 failed",
		"exceptions.0.mechanism.type":    "generic",
		"exceptions.0.mechanism.handled": true, "exceptions.0.mechanism.exception_id": nil,
		"exceptions.0.frames.0.function": "TestCaptureError",
		"exceptions.0.frames.0.module":   modulePath,
		"exceptions.0.frames.0.file":     "capture_test.go",
		"exceptions.0.frames.0.in_app":   nil,
		"contexts.runtime.name":          "go",
		"contexts.exception.Code":        "E42", "contexts.exception.Order": nil,
	})
	if line, _ := at(event, "exceptions.0.frames.0.context.line").(string); !strings.Contains(line, "CaptureError(background") {
		t.Errorf("the source line is %q", line)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Errorf("the id %q is not a UUID", id)
	}
	if LastEventID(background) != id {
		t.Errorf("the last id is %q, want %q", LastEventID(background), id)
	}
	if event["stacktrace"] != nil || event["debug_meta"] != nil {
		t.Error("the event has a field that this SDK never sends")
	}
}

func TestSendErrorFields(t *testing.T) {
	memory := start(t, Options{SendErrorFields: true})
	CaptureError(background, fmt.Errorf("order: %w", &paymentError{Code: "E42", Order: 7, private: "x"}))
	expect(t, onlyEvent(t, memory), map[string]any{
		"contexts.exception.Code": "E42", "contexts.exception.Order": 7.0, "contexts.exception.private": nil,
	})
}

func TestTheFunctionsDoNothingBeforeInit(t *testing.T) {
	current.Store(nil)
	globalScope = newScope()
	var none context.Context
	for _, ctx := range []context.Context{none, background} {
		if id := CaptureError(ctx, io.EOF) + CaptureMessage(ctx, "x", LevelInfo) + CapturePanic(ctx, "x") +
			CaptureEvent(ctx, Event{"message": "x"}) + LastEventID(ctx); id != "" {
			t.Errorf("got the id %q", id)
		}
		AddBreadcrumb(ctx, Breadcrumb{Message: "x"})
		SetUser(ctx, User{ID: "1"})
		SetTag(ctx, "a", "b")
		SetTags(ctx, map[string]string{"a": "b"})
		SetContext(ctx, "a", map[string]any{"b": 1})
		SetExtra(ctx, "a", 1)
		SetFingerprint(ctx, "a")
		SetTransaction(ctx, "a")
		SetLevel(ctx, LevelInfo)
		AddIntegration("x")
		if NewScope(ctx) == nil || NewIsolationScope(ctx) == nil {
			t.Error("a new scope has no context")
		}
	}
	if !Flush(time.Second) || !Close() {
		t.Error("Flush and Close must return true")
	}
	if values := globalScope.read(); len(values.tags)+len(values.extra)+len(values.contexts)+len(values.breadcrumbs) > 0 ||
		values.user != nil || values.level != "" {
		t.Errorf("the global scope has data: %+v", values)
	}
}

func TestNilArguments(t *testing.T) {
	memory := start(t, Options{})
	var none context.Context
	var typed *paymentError
	if CaptureError(none, nil) != "" || CapturePanic(none, nil) != "" || CaptureEvent(none, nil) != "" {
		t.Error("a nil value gave an event")
	}
	if CaptureError(none, typed) == "" {
		t.Error("a nil pointer in an error gave no event")
	}
	expect(t, onlyEvent(t, memory), map[string]any{
		"exceptions.0.type": "paymentError", "exceptions.0.message": "<nil>",
	})
}

func TestMessages(t *testing.T) {
	memory := start(t, Options{})
	CaptureMessage(background, "The import ended", "")
	CaptureMessageWith(background, "The order {order} has {count} items and {missing}. {password}", LevelWarning,
		map[string]any{"order": 42, "count": int8(3), "password": "hunter2"})
	found := events(t, memory)
	expect(t, found[0], map[string]any{
		"level": "info", "message.formatted": "The import ended", "message.template": nil,
		"message.params": nil, "stacktrace": nil, "exceptions": nil,
	})
	expect(t, found[1], map[string]any{
		"level":             "warning",
		"message.formatted": "The order 42 has 3 items and {missing}. [Filtered]",
		"message.template":  "The order {order} has {count} items and {missing}. {password}",
		"message.params":    []any{42.0, 3.0, "[Filtered]"},
	})
}

func TestAttachStacktrace(t *testing.T) {
	memory := start(t, Options{AttachStacktrace: true})
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{"stacktrace.frames.0.function": "TestAttachStacktrace"})
}

func TestCaptureEvent(t *testing.T) {
	memory := start(t, Options{Tags: map[string]string{"region": "mx", "own": "option"}})
	SetTransaction(background, "scope")
	given := Event{
		"message": "a text", "level": "warn", "transaction": "own", "tags": map[string]string{"own": "event"},
		"extra": struct{ Total int }{7}, "user": map[string]any{"id": 42, "email": "ana@example.com"},
		"exceptions":  []map[string]any{{"type": "T", "message": "m", "frames": []map[string]any{{"file": "a.go", "line": 3}}}},
		"fingerprint": []string{"a", "b"},
	}
	CaptureEvent(background, given)
	expect(t, onlyEvent(t, memory), map[string]any{
		"message.formatted": "a text", "level": "warning", "transaction": "own", "tags.own": "event", "tags.region": "mx",
		"extra.Total": 7.0, "user.id": "42", "user.email": "ana@example.com", "exceptions.0.frames.0.line": 3.0,
		"fingerprint": []any{"a", "b"}, "platform": "go", "contexts.runtime.name": "go",
	})
	if len(given) != 8 || given["platform"] != nil {
		t.Error("the SDK changed the event of the app")
	}
}

func TestAnEventWithNoMessage(t *testing.T) {
	log := &lines{}
	memory := start(t, Options{Logger: log.add})
	if CaptureEvent(background, Event{"level": "error"}) != "" || CaptureEvent(background, Event{"exceptions": []any{}}) != "" {
		t.Error("the SDK took an event with no message")
	}
	if log.text() != "[mothtrap] An event had no message and no exceptions. The SDK dropped the event." {
		t.Errorf("the log is %q", log.text())
	}
	CaptureMessage(background, "", LevelInfo)
	CaptureEvent(background, Event{"message": map[string]any{"template": "a {b}"}})
	found := events(t, memory)
	expect(t, found[0], map[string]any{"message.formatted": ""})
	expect(t, found[1], map[string]any{"message.formatted": "a {b}"})
}

func TestScopes(t *testing.T) {
	memory := start(t, Options{})
	SetTag(background, "place", "global")
	SetUser(background, User{ID: "global"})
	AddBreadcrumb(background, Breadcrumb{Message: "global"})

	request := NewIsolationScope(background)
	SetTag(request, "place", "request")
	SetUser(request, User{
		ID: "42", Email: "ana@example.com", Username: "ana", Name: "Ana", IPAddress: "192.0.2.1", Data: map[string]any{"plan": "pro"},
	})
	SetContext(request, "order", map[string]any{"total": 12.5})
	SetContext(request, "gone", map[string]any{"a": 1})
	SetContext(request, "gone", nil)
	SetExtra(request, "cart", []int{1, 2})
	SetFingerprint(request, "{{ default }}", "acme")
	SetTransaction(request, "job")
	SetLevel(request, LevelWarning)
	AddBreadcrumb(request, Breadcrumb{
		Type: "http", Category: "api", Message: "request", Level: LevelError, Data: map[string]any{"status": 500},
	})

	child := NewScope(request)
	SetTag(child, "child", "yes")
	SetUser(child, User{})
	AddBreadcrumb(child, Breadcrumb{Message: "child", Type: "unknown"})

	CaptureMessage(background, "global", LevelInfo)
	CaptureMessage(request, "request", LevelInfo)
	CaptureMessage(child, "child", LevelInfo)
	CaptureMessage(NewIsolationScope(request), "clean", LevelInfo)
	found := events(t, memory)
	expect(t, found[0], map[string]any{
		"tags.place": "global", "user.id": "global", "level": "info", "breadcrumbs.1": nil, "extra": nil,
		"fingerprint": nil, "transaction": nil,
	})
	expect(t, found[1], map[string]any{
		"tags.place": "request", "tags.child": nil, "user.id": "42", "user.email": "ana@example.com",
		"user.username": "ana", "user.name": "Ana", "user.ip_address": "192.0.2.1", "user.data.plan": "pro",
		"contexts.order.total": 12.5, "contexts.gone": nil, "extra.cart": []any{1.0, 2.0},
		"fingerprint": []any{"{{ default }}", "acme"}, "transaction": "job", "level": "warning",
		"breadcrumbs.0.message": "global", "breadcrumbs.1.message": "request", "breadcrumbs.1.type": "http",
		"breadcrumbs.1.category": "api", "breadcrumbs.1.level": "error", "breadcrumbs.1.data.status": 500.0,
		"breadcrumbs.2": nil,
	})
	expect(t, found[2], map[string]any{
		"tags.place": "request", "tags.child": "yes", "user": nil, "breadcrumbs.2.message": "child",
		"breadcrumbs.2.type": "default", "breadcrumbs.2.level": "info",
	})
	expect(t, found[3], map[string]any{"tags.place": "global", "user.id": "global", "transaction": nil, "breadcrumbs.1": nil})
}

// frameworkContext keeps its values by a text, as *gin.Context does.
type frameworkContext struct {
	context.Context
	inner context.Context
}

func (f *frameworkContext) Value(key any) any {
	if key == ContextKey {
		return f.inner
	}
	return nil
}

func TestContextOfAFramework(t *testing.T) {
	memory := start(t, Options{})
	inner := NewIsolationScope(background)
	SetTag(&frameworkContext{background, inner}, "a", "b")
	var broken *frameworkContext
	withFreeStack(func() { SetTag(broken, "global", "yes") })
	CaptureMessage(inner, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{"tags.a": "b", "tags.global": "yes"})
}

func TestBreadcrumbLimit(t *testing.T) {
	memory := start(t, Options{MaxBreadcrumbs: 3})
	for index := range 10 {
		AddBreadcrumb(background, Breadcrumb{Message: fmt.Sprint(index)})
	}
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{
		"breadcrumbs.0.message": "7", "breadcrumbs.2.message": "9", "breadcrumbs.3": nil,
	})

	memory = start(t, Options{MaxBreadcrumbs: -1})
	AddBreadcrumb(background, Breadcrumb{Message: "x"})
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{"breadcrumbs": nil})
}

func TestTheSDKCopiesTheDataAtTheCall(t *testing.T) {
	memory := start(t, Options{})
	data := map[string]any{"list": []string{"a"}}
	SetExtra(background, "data", data)
	SetContext(background, "data", data)
	AddBreadcrumb(background, Breadcrumb{Message: "x", Data: data})
	data["list"].([]string)[0] = "changed"
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{
		"extra.data.list.0": "a", "contexts.data.list.0": "a", "breadcrumbs.0.data.list.0": "a",
	})
}

func TestIgnoreRules(t *testing.T) {
	isIgnored := func(t *testing.T, options Options, send func()) bool {
		t.Helper()
		log := &lines{}
		options.Debug, options.Logger = true, log.add
		memory := start(t, options)
		send()
		count := len(events(t, memory))
		if count == 0 && !strings.Contains(log.text(), "The SDK did not send 1 event. The cause is the option ") {
			t.Errorf("the debug log has no cause: %s", log.text())
		}
		return count == 0
	}
	fail := func(err error) func() { return func() { CaptureError(background, err) } }
	wrapped := fmt.Errorf("load: %w", valueError{"order"})
	cases := map[string]struct {
		options Options
		send    func()
		want    bool
	}{
		"level":               {Options{MinLevel: "warn"}, func() { CaptureMessage(background, "x", LevelInfo) }, true},
		"same level":          {Options{MinLevel: LevelWarning}, func() { CaptureMessage(background, "x", LevelWarning) }, false},
		"scope level":         {Options{MinLevel: LevelError}, func() { SetLevel(background, LevelInfo); fail(io.EOF)() }, true},
		"error":               {Options{IgnoreErrors: []error{io.EOF}}, fail(fmt.Errorf("read: %w", io.EOF)), true},
		"other error":         {Options{IgnoreErrors: []error{io.EOF, nil}}, fail(io.ErrUnexpectedEOF), false},
		"type":                {Options{IgnoreErrorTypes: []string{"valueError"}}, fail(wrapped), true},
		"type with a package": {Options{IgnoreErrorTypes: []string{modulePath + ".valueError"}}, fail(wrapped), true},
		"other type":          {Options{IgnoreErrorTypes: []string{"other.valueError"}}, fail(wrapped), false},
		"message":             {Options{IgnoreMessages: []string{"no order"}}, fail(wrapped), true},
		"other message":       {Options{IgnoreMessages: []string{"no user"}}, fail(wrapped), false},
		"pattern":             {Options{IgnoreMessagePatterns: []*regexp.Regexp{regexp.MustCompile(`^load: no \w+$`)}}, fail(wrapped), true},
		"message event":       {Options{IgnoreMessages: []string{"beat"}}, func() { CaptureEvent(background, Event{"message": "heartbeat"}) }, true},
		"panic":               {Options{IgnoreMessages: []string{"beat"}}, func() { CapturePanic(background, "heartbeat") }, true},
		"transaction": {Options{IgnoreTransactions: []string{"GET /health*"}}, func() {
			SetTransaction(background, "GET /healthz")
			fail(io.EOF)()
		}, true},
		"other transaction": {Options{IgnoreTransactions: []string{"GET /health"}}, func() {
			SetTransaction(background, "GET /healthz")
			fail(io.EOF)()
		}, false},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if got := isIgnored(t, test.options, test.send); got != test.want {
				t.Errorf("ignored is %v, want %v", got, test.want)
			}
		})
	}
}

func TestSampleRate(t *testing.T) {
	memory := start(t, Options{SampleRate: 0.2, MaxQueueSize: 5000})
	for index := range 2000 {
		CaptureMessage(background, fmt.Sprint(index), LevelInfo)
	}
	if count := len(events(t, memory)); count < 280 || count > 520 {
		t.Errorf("got %d of 2000 events, want about 400", count)
	}
}

func TestBeforeSend(t *testing.T) {
	log := &lines{}
	failure := errors.New("the error")
	memory := start(t, Options{Logger: log.add, BeforeSend: func(event Event, hint *Hint) Event {
		if hint.Error == nil {
			switch event["message"].(map[string]any)["formatted"] {
			case "drop":
				return nil
			case "panic":
				panic("the hook has the secret hunter2")
			}
		}
		if hint.Error != nil && (hint.Error != failure || hint.Context != background) {
			t.Errorf("the hint is %+v", hint)
		}
		event["tags"] = map[string]string{"hook": strings.Repeat("x", 500)}
		event["extra"] = map[string]any{"count": 3}
		return event
	}})
	CaptureError(background, failure)
	CaptureMessage(background, "drop", LevelInfo)
	CaptureMessage(background, "panic", LevelInfo)
	event := onlyEvent(t, memory)
	expect(t, event, map[string]any{"extra.count": 3.0, "tags.hook": strings.Repeat("x", 197) + "..."})
	if text := log.text(); !strings.Contains(text, "BeforeSend had a panic. The SDK dropped the event.") || strings.Contains(text, "hunter2") {
		t.Errorf("the log is %q", text)
	}
}

func TestADroppedErrorCanComeAgain(t *testing.T) {
	isOpen := false
	memory := start(t, Options{BeforeSend: func(event Event, _ *Hint) Event {
		if isOpen {
			return event
		}
		return nil
	}})
	failure := errors.New("x")
	CaptureError(background, failure)
	isOpen = true
	CaptureError(background, failure)
	onlyEvent(t, memory)
}

func TestBeforeBreadcrumb(t *testing.T) {
	log := &lines{}
	memory := start(t, Options{Logger: log.add, BeforeBreadcrumb: func(breadcrumb *Breadcrumb, _ *Hint) *Breadcrumb {
		switch breadcrumb.Message {
		case "drop":
			return nil
		case "panic":
			panic("x")
		}
		breadcrumb.Data["new"] = 1
		return breadcrumb
	}})
	data := map[string]any{"a": 1}
	for _, message := range []string{"drop", "panic", "keep"} {
		AddBreadcrumb(background, Breadcrumb{Message: message, Data: data})
	}
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{
		"breadcrumbs.0.message": "keep", "breadcrumbs.0.data.new": 1.0, "breadcrumbs.1": nil,
	})
	if len(data) != 1 {
		t.Error("the hook changed the map of the app")
	}
	if log.count("BeforeBreadcrumb had a panic") != 1 {
		t.Errorf("the log is %q", log.text())
	}
}

// loud calls the SDK from its Error method.
type loud struct{}

func (loud) Error() string {
	CaptureError(background, errors.New("from inside"))
	CaptureMessage(background, "from inside", LevelError)
	Flush(time.Hour)
	return "loud"
}

func TestAHookThatCallsTheSDKStartsNoLoop(t *testing.T) {
	memory := start(t, Options{
		Debug: true,
		Logger: func(string) {
			CaptureMessage(background, "from the logger", LevelError)
			Flush(time.Hour)
		},
		BeforeSend: func(event Event, _ *Hint) Event {
			CaptureError(background, errors.New("from the hook"))
			AddBreadcrumb(background, Breadcrumb{Message: "from the hook"})
			return event
		},
		BeforeBreadcrumb: func(breadcrumb *Breadcrumb, _ *Hint) *Breadcrumb {
			AddBreadcrumb(background, Breadcrumb{Message: "again"})
			return breadcrumb
		},
	})
	AddBreadcrumb(background, Breadcrumb{Message: "x"})
	CaptureError(background, loud{})
	expect(t, onlyEvent(t, memory), map[string]any{
		"exceptions.0.message": "loud", "breadcrumbs.0.message": "x", "breadcrumbs.1": nil,
	})
}

func TestNothingPanicsIntoTheApp(t *testing.T) {
	memory := start(t, Options{})
	cycle := map[string]any{}
	cycle["self"] = cycle
	bad := []any{cycle, panics{"x"}, func() {}, make(chan int), struct{ A any }{cycle}, brokenError{}, &brokenError{}}
	for _, value := range bad {
		SetExtra(background, "bad", value)
		SetContext(background, "bad", map[string]any{"bad": value})
		SetUser(background, User{ID: "1", Data: map[string]any{"bad": value}})
		AddBreadcrumb(background, Breadcrumb{Message: "x", Data: map[string]any{"bad": value}})
		CapturePanic(background, value)
		CaptureEvent(background, Event{
			"message": value, "exceptions": value, "tags": value, "breadcrumbs": []any{value}, "level": value,
			"request": value, "user": value, "contexts": value, "fingerprint": value, "stacktrace": value, "extra": value,
		})
		CaptureMessageWith(background, "{bad}", LevelInfo, map[string]any{"bad": value})
	}
	CaptureError(background, brokenError{})
	if count := len(events(t, memory)); count != 3*len(bad)+1 {
		t.Errorf("got %d events, want %d", count, 3*len(bad)+1)
	}
}

type brokenError struct{}

func (brokenError) Error() string { panic("no text") }
func (brokenError) Unwrap() error { panic("no cause") }

func TestOneErrorGivesOneEvent(t *testing.T) {
	captureHere := func(ctx context.Context, err error) string { return CaptureError(ctx, err) }
	captureThere := func(ctx context.Context, err error) string { return CaptureError(ctx, err) }
	ctx := func() context.Context { return NewIsolationScope(background) }

	t.Run("the same error from another place", func(t *testing.T) {
		start(t, Options{})
		scope, failure := ctx(), errors.New("x")
		if captureHere(scope, failure) == "" || captureThere(scope, failure) != "" {
			t.Error("the error must go out one time")
		}
		if captureThere(NewScope(scope), fmt.Errorf("again: %w", failure)) != "" {
			t.Error("a wrapped error of a child scope must not go out again")
		}
		if captureThere(ctx(), failure) == "" {
			t.Error("the error of another scope must go out")
		}
	})
	t.Run("the same place", func(t *testing.T) {
		start(t, Options{})
		scope := ctx()
		for range 3 {
			if captureHere(scope, io.EOF) == "" {
				t.Error("each step of a loop must give an event")
			}
		}
	})
	t.Run("no pointer", func(t *testing.T) {
		start(t, Options{})
		scope := ctx()
		if captureHere(scope, valueError{"a"}) == "" || captureThere(scope, valueError{"a"}) == "" {
			t.Error("an error that is not a pointer has no identity")
		}
	})
	t.Run("a common cause", func(t *testing.T) {
		start(t, Options{})
		scope := ctx()
		if captureHere(scope, fmt.Errorf("a: %w", io.EOF)) == "" || captureThere(scope, fmt.Errorf("b: %w", io.EOF)) == "" {
			t.Error("two errors with the same cause must both go out")
		}
	})
	t.Run("one second later", func(t *testing.T) {
		start(t, Options{})
		scope := ctx()
		captureHere(scope, io.EOF)
		memory := scopeOf(scope).memory
		memory.entries[0].moment = time.Now().Add(-repeatTime)
		if captureThere(scope, io.EOF) == "" {
			t.Error("the error must go out again after one second")
		}
	})
}

func TestLimitsOfAnEvent(t *testing.T) {
	memory := start(t, Options{Environment: strings.Repeat("e", 100)})
	long := strings.Repeat("ñ", 20_000)
	SetTag(background, "long", long)
	SetTag(background, strings.Repeat("n", 65), "x")
	SetTransaction(background, long)
	CaptureError(background, errors.New(long))
	event := onlyEvent(t, memory)
	for path, want := range map[string]int{
		"exceptions.0.message": 8192, "tags.long": 200, "transaction": 200, "environment": 64,
	} {
		text, _ := at(event, path).(string)
		if got := len([]rune(text)); got != want || !strings.HasSuffix(text, "...") {
			t.Errorf("%s has %d characters, want %d", path, got, want)
		}
	}
	if tags := event["tags"].(map[string]any); len(tags) != 1 {
		t.Errorf("got the tags %v", tags)
	}
}

func TestTheScrubberReadsTheTextAfterACut(t *testing.T) {
	memory := start(t, Options{})
	// The cut at 8,192 characters is between the password and the "@".
	secret := "postgres://user:" + "hunter2hunter2@db.internal/shop"
	CaptureError(background, errors.New(strings.Repeat("a ", 4085)+secret))
	message, _ := at(onlyEvent(t, memory), "exceptions.0.message").(string)
	if len(message) != 8192 {
		t.Errorf("the message has %d characters", len(message))
	}
	if strings.Contains(message, "hunter") {
		t.Errorf("the message has a secret: %q", message[8150:])
	}
}

func TestALargeEventLosesItsOptionalData(t *testing.T) {
	log := &lines{}
	memory := start(t, Options{Logger: log.add})
	wide := map[string]any{}
	for index := range 100 {
		wide[fmt.Sprint("key", index)] = strings.Repeat("\x01", 1024)
	}
	for index := range 20 {
		AddBreadcrumb(background, Breadcrumb{Message: fmt.Sprint(index), Data: map[string]any{"text": strings.Repeat("\x01", 1024)}})
	}
	SetExtra(background, "wide", wide)
	SetContext(background, "wide", wide)
	CaptureMessage(background, "x", LevelInfo)
	event := onlyEvent(t, memory)
	expect(t, event, map[string]any{"breadcrumbs.10": nil, "breadcrumbs.9.message": "19", "extra": nil})
	if at(event, "contexts.wide.key1") == nil {
		t.Error("the context of the app is missing")
	}

	memory.Reset()
	SetContext(background, "wide2", wide)
	CaptureMessage(background, "x", LevelInfo)
	if count := len(events(t, memory)); count != 0 || log.count("larger than 1 MiB") != 1 {
		t.Errorf("got %d events and the log %q", count, log.text())
	}
}

func TestManyGoroutines(t *testing.T) {
	memory := start(t, Options{MaxQueueSize: 10_000})
	shared := NewIsolationScope(background)
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			own := NewIsolationScope(background)
			SetTag(own, "worker", fmt.Sprint(worker))
			for index := range 50 {
				SetTag(shared, "worker", fmt.Sprint(worker))
				AddBreadcrumb(shared, Breadcrumb{Message: "x"})
				SetExtra(background, "worker", worker)
				CaptureError(shared, fmt.Errorf("shared %d", index))
				CaptureError(own, fmt.Errorf("own %d", worker))
				CaptureMessage(NewScope(own), "x", LevelInfo)
			}
		})
	}
	group.Wait()
	found := events(t, memory)
	if len(found) != 1200 {
		t.Errorf("got %d events", len(found))
	}
	for _, event := range found {
		if text, _ := at(event, "exceptions.0.message").(string); strings.HasPrefix(text, "own") &&
			text != "own "+event["tags"].(map[string]any)["worker"].(string) {
			t.Fatalf("the event %q has the tags %v", text, event["tags"])
		}
	}
}

func TestDisabled(t *testing.T) {
	for name, options := range map[string]Options{"option": {Disabled: true}, "environment": {}} {
		t.Run(name, func(t *testing.T) {
			memory := &MemoryTransport{}
			t.Setenv("MOTHTRAP_ENABLED", map[string]string{"environment": "false"}[name])
			options.Transport = memory
			if err := Init(options); err != nil {
				t.Fatal(err)
			}
			if CaptureError(background, io.EOF) != "" || !Close() || len(memory.Events()) != 0 {
				t.Error("the SDK is not off")
			}
		})
	}
}

func TestASecondInitReplacesTheClient(t *testing.T) {
	first := start(t, Options{})
	CaptureMessage(background, "first", LevelInfo)
	second := &MemoryTransport{}
	if err := Init(Options{Transport: second}); err != nil {
		t.Fatal(err)
	}
	CaptureMessage(background, "second", LevelInfo)
	expect(t, onlyEvent(t, second), map[string]any{"message.formatted": "second"})
	for range 200 {
		if len(first.Events()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(first.Events()) != 1 {
		t.Error("the first client lost its event")
	}
	Close()
	checkGoroutines(t)
}
