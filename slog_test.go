package mothtrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/slogtest"
)

func TestSlogRecords(t *testing.T) {
	memory := start(t, Options{})
	var out bytes.Buffer
	logger := slog.New(NewSlogHandler(slog.NewTextHandler(&out, nil), nil))
	ctx := NewIsolationScope(background)
	SetTag(ctx, "a", "b")

	logger.DebugContext(ctx, "debug")
	logger.InfoContext(ctx, "info", "order", 7)
	logger.WarnContext(ctx, "warning")
	logger.With("shop", "mx").WithGroup("order").With("id", 7).ErrorContext(ctx, "the payment failed",
		"password", "hunter2", slog.Group("more", "total", 1.5), "error", fmt.Errorf("charge: %w", &paymentError{Code: "E42"}))
	logger.ErrorContext(ctx, "no error")

	found := events(t, memory)
	if len(found) != 2 {
		t.Fatalf("got %d events", len(found))
	}
	expect(t, found[0], map[string]any{
		"level": "error", "message.formatted": "the payment failed", "tags.a": "b",
		"extra.shop": "mx", "extra.order.id": 7.0, "extra.order.password": filtered, "extra.order.more.total": 1.5,
		"extra.order.error": nil,
		"exceptions.0.type": "error", "exceptions.0.mechanism.type": "slog", "exceptions.0.mechanism.handled": true,
		"exceptions.1.type": "paymentError", "exceptions.0.frames.0.function": "TestSlogRecords",
		"breadcrumbs.0.message": "info", "breadcrumbs.0.category": "log", "breadcrumbs.0.level": "info",
		"breadcrumbs.0.data.order": 7.0, "breadcrumbs.1.message": "warning", "breadcrumbs.1.level": "warning", "breadcrumbs.2": nil,
	})
	expect(t, found[1], map[string]any{
		"message.formatted": "no error", "exceptions": nil, "stacktrace.frames.0.function": "TestSlogRecords",
		"stacktrace.frames.1": nil, "breadcrumbs.2.message": "the payment failed", "breadcrumbs.2.type": "error", "extra": nil,
	})
	if text := out.String(); strings.Count(text, "\n") != 4 || !strings.Contains(text, "order.id=7") {
		t.Errorf("the next handler wrote %q", text)
	}
}

func TestSlogLevels(t *testing.T) {
	memory := start(t, Options{})
	level := new(slog.LevelVar)
	level.Set(slog.LevelWarn)
	logger := slog.New(NewSlogHandler(nil, &SlogOptions{EventLevel: level, BreadcrumbLevel: SlogOff}))
	logger.Info("info")
	logger.Warn("warning")
	logger.Log(background, slog.LevelError+4, "critical")
	logger.Log(background, slog.LevelError+6, "fatal")
	level.Set(SlogOff)
	logger.Error("off")
	found := events(t, memory)
	if len(found) != 3 {
		t.Fatalf("got %d events", len(found))
	}
	for index, want := range []string{"warning", "critical", "fatal"} {
		expect(t, found[index], map[string]any{"level": want, "breadcrumbs": nil})
	}
	if logger.Enabled(background, slog.LevelError) {
		t.Error("a logger with no handler and no level is on")
	}
}

func TestSlogFollowsTheRulesOfAHandler(t *testing.T) {
	start(t, Options{})
	var out bytes.Buffer
	handler := NewSlogHandler(slog.NewJSONHandler(&out, nil), nil)
	err := slogtest.TestHandler(handler, func() []map[string]any {
		var found []map[string]any
		for line := range strings.Lines(out.String()) {
			var record map[string]any
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatal(err)
			}
			found = append(found, record)
		}
		return found
	})
	if err != nil {
		t.Error(err)
	}
}

func TestSlogBeforeInit(t *testing.T) {
	Close()
	var out bytes.Buffer
	logger := slog.New(NewSlogHandler(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelWarn}), nil))
	logger.Info("info")
	logger.Error("error")
	if strings.Count(out.String(), "\n") != 1 || logger.Enabled(background, slog.LevelInfo) {
		t.Errorf("the next handler wrote %q", out.String())
	}
}

func TestAnErrorAndItsLogLineGiveOneEvent(t *testing.T) {
	memory := start(t, Options{})
	logger := slog.New(NewSlogHandler(nil, nil))
	ctx := NewIsolationScope(background)
	failure := errors.New("no money")
	CaptureError(ctx, failure)
	logger.ErrorContext(ctx, "the payment failed", "err", failure)
	logger.With("error", failure).ErrorContext(ctx, "again")
	onlyEvent(t, memory)
}

func TestTheErrorOfARecord(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	for name, test := range map[string]struct {
		attributes []slog.Attr
		want       error
		path       string
	}{
		"none":          {[]slog.Attr{slog.String("error", "text")}, nil, ""},
		"a common name": {[]slog.Attr{slog.Any("cause", first), slog.Any("error", second)}, second, "own.error"},
		"another name":  {[]slog.Attr{slog.Any("cause", first), slog.Any("other", second)}, first, "own.cause"},
		"a group":       {[]slog.Attr{slog.Group("g", slog.Any("err", first))}, first, "own.g.err"},
		"an open group": {[]slog.Attr{slog.Group("", slog.Any("err", first))}, first, "own.err"},
	} {
		got := findError(test.attributes, []string{"own"})
		if got.err != test.want || strings.Join(got.path, ".") != test.path {
			t.Errorf("%s gives %v at %v", name, got.err, got.path)
		}
	}
}

func TestTheErrorIsNotInTheExtraData(t *testing.T) {
	memory := start(t, Options{})
	logger := slog.New(NewSlogHandler(nil, nil))
	logger.WithGroup("g").With("err", errors.New("first")).Error("a")
	logger.Error("b", slog.Group("g", "error", errors.New("second"), "id", 7))
	found := events(t, memory)
	expect(t, found[0], map[string]any{"exceptions.0.message": "first", "extra": nil})
	expect(t, found[1], map[string]any{
		"exceptions.0.message": "second", "extra": map[string]any{"g": map[string]any{"id": 7.0}},
		"breadcrumbs.0.data.g.err": "*errors.errorString: first",
	})
}

func TestSlogCopiesTheAttributes(t *testing.T) {
	memory := start(t, Options{})
	list := []string{"a"}
	logger := slog.New(NewSlogHandler(nil, nil)).With("list", list)
	list[0] = "changed"
	logger.Error("x")
	expect(t, onlyEvent(t, memory), map[string]any{"extra.list.0": "a"})
}

func TestTheOwnLinesOfTheSDKAreNoEvents(t *testing.T) {
	var logger *slog.Logger
	memory := start(t, Options{Debug: true, Logger: func(line string) { logger.Error(line) }, IgnoreErrors: []error{io.EOF}})
	logger = slog.New(NewSlogHandler(nil, nil))
	CaptureError(background, io.EOF)
	logger.Error("[mothtrap] a line")
	if count := len(events(t, memory)); count != 0 {
		t.Errorf("got %d events", count)
	}
}

func TestARecordOfAnotherGoroutine(t *testing.T) {
	memory := start(t, Options{})
	handler := NewSlogHandler(nil, nil)
	records := make(chan slog.Record, 1)
	slog.New(channelHandler(records)).Error("x", "error", errors.New("no money"))
	if err := handler.Handle(background, <-records); err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(background, slog.Record{Level: slog.LevelError, Message: "no place"}); err != nil {
		t.Fatal(err)
	}
	found := events(t, memory)
	expect(t, found[0], map[string]any{"exceptions.0.frames.0.function": "TestARecordOfAnotherGoroutine"})
	expect(t, found[1], map[string]any{"message.formatted": "no place", "stacktrace": nil})
}

type channelHandler chan slog.Record

func (channelHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c channelHandler) Handle(_ context.Context, record slog.Record) error {
	c <- record.Clone()
	return nil
}
func (c channelHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c channelHandler) WithGroup(string) slog.Handler      { return c }
