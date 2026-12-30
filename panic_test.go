package mothtrap

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestMain runs a small app in place of the tests when a test asks for it.
func TestMain(m *testing.M) {
	if app := apps[os.Getenv("MOTHTRAP_TEST_APP")]; app != nil {
		if err := Init(Options{Environment: "app"}); err != nil {
			panic(err)
		}
		app()
		return
	}
	os.Exit(m.Run())
}

func mainApp() {
	defer Close()
	defer Recover()
	panic("the app stops")
}

func runtimeApp() {
	defer Recover()
	addTo(nil)
}

//go:noinline
func addTo(values map[string]int) { values["a"] = 1 }

var apps = map[string]func(){
	"main":    mainApp,
	"runtime": runtimeApp,
	"error": func() {
		defer Recover()
		panic(errors.New("the error stops the app"))
	},
	"goroutine": func() {
		ctx := NewIsolationScope(context.Background())
		SetTag(ctx, "job", "7")
		Go(ctx, func(context.Context) { panic("the job stops") })
		time.Sleep(time.Minute)
	},
	"no panic": func() {
		defer Close()
		defer Recover()
		done := make(chan struct{})
		Go(context.Background(), func(ctx context.Context) {
			CaptureMessage(ctx, "done", LevelInfo)
			close(done)
		})
		<-done
	},
}

func runApp(t *testing.T, name, address string) (output string, code int, took time.Duration) {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(path)
	command.Env = append(os.Environ(), "MOTHTRAP_TEST_APP="+name, "MOTHTRAP_URL="+address, "MOTHTRAP_KEY="+testKey, "MOTHTRAP_ENABLED=")
	started := time.Now()
	data, err := command.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(data), command.ProcessState.ExitCode(), time.Since(started)
}

func TestAPanicEndsTheProgram(t *testing.T) {
	for name, want := range map[string]map[string]any{
		"main": {
			"level": "fatal", "exceptions.0.type": "panic", "exceptions.0.message": "the app stops", "environment": "app",
			"exceptions.0.mechanism.type": "panic", "exceptions.0.mechanism.handled": false,
			"exceptions.0.frames.0.function": "mainApp",
		},
		"error":     {"exceptions.0.type": "error", "exceptions.0.message": "the error stops the app"},
		"runtime":   {"exceptions.0.type": "runtime.Error", "exceptions.0.module": "runtime", "exceptions.0.message": "assignment to entry in nil map", "exceptions.0.frames.0.function": "addTo", "exceptions.0.frames.1.function": "runtimeApp"},
		"goroutine": {"level": "fatal", "exceptions.0.message": "the job stops", "tags.job": "7"},
		"no panic":  {"message.formatted": "done"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &server{}
			web := httptest.NewServer(s)
			defer web.Close()
			output, code, _ := runApp(t, name, web.URL)
			wantCode := 2
			if name == "no panic" {
				wantCode = 0
			} else if !strings.Contains(output, "panic: ") || !strings.Contains(output, "goroutine ") {
				t.Errorf("the output is %q", output)
			}
			if code != wantCode {
				t.Errorf("the exit code is %d, want %d: %s", code, wantCode, output)
			}
			found := s.all()
			if len(found) != 1 || len(found[0].ids) != 1 {
				t.Fatalf("got %d requests", len(found))
			}
			expect(t, at(found[0].payload, "items.0.data"), want)
		})
	}
}

func TestAPanicDoesNotWaitForASlowServer(t *testing.T) {
	stop := make(chan struct{})
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer web.Close()
	defer close(stop)
	_, code, took := runApp(t, "error", web.URL)
	if code != 2 || took > 20*time.Second {
		t.Errorf("the exit code is %d after %v", code, took)
	}
}

func TestCapturePanic(t *testing.T) {
	memory := start(t, Options{})
	func() {
		defer func() { CapturePanic(background, recover()) }()
		var list []int
		_ = list[len(os.Args)+5]
	}()
	withFreeStack(func() {
		defer func() { CapturePanic(background, recover()) }()
		var pointer *paymentError
		_ = pointer.Code
	})
	CapturePanic(background, struct{ Code int }{7})
	func() {
		defer func() { _ = recover() }()
		defer Recover()
		panic("main")
	}()
	found := events(t, memory)
	expect(t, found[0], map[string]any{
		"level": "error", "exceptions.0.type": "boundsError", "exceptions.0.module": "runtime",
		"exceptions.0.frames.0.function": "TestCapturePanic.func1", "exceptions.0.frames.1.function": "TestCapturePanic",
	})
	expect(t, found[1], map[string]any{
		"exceptions.0.type": "runtime.Error", "exceptions.0.frames.0.function": "TestCapturePanic.func2",
		"exceptions.0.message": "runtime error: invalid memory address or nil pointer dereference",
	})
	expect(t, found[2], map[string]any{
		"exceptions.0.type": "panic", "exceptions.0.message": `{"Code":7}`, "exceptions.0.frames.0.function": "TestCapturePanic",
	})
	expect(t, found[3], map[string]any{"level": "fatal", "exceptions.0.frames.0.function": "TestCapturePanic.func3"})
}

func TestTheStackOfANestedPanic(t *testing.T) {
	memory := start(t, Options{})
	func() {
		defer func() { CapturePanic(background, recover()) }()
		defer func() {
			_ = recover()
			panic("second")
		}()
		panic("first")
	}()
	expect(t, onlyEvent(t, memory), map[string]any{
		"exceptions.0.message": "second", "exceptions.0.frames.0.function": "TestTheStackOfANestedPanic.func1.2",
	})
}
