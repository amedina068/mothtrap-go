// Command go-plain is the driver of the contract suite for the package mothtrap.
//
// The runner gives the scenario name as the last argument. The driver prints one JSON line at the
// end. The README of the contract suite in mothtrap-protocol describes what each scenario does.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amedina068/mothtrap-go"
	"github.com/amedina068/mothtrap-go/contract/drivers/go-plain/helper"
)

const (
	flushTime = 30 * time.Second
	driver    = "github.com/amedina068/mothtrap-go/contract/drivers/go-plain"
)

var (
	background = context.Background()
	output     = map[string]any{"ok": true}
)

func env(name string) string { return os.Getenv("MOTHTRAP_" + name) }

// outagePause is the length of the outage pause. The runner makes it short.
func outagePause() time.Duration {
	if count, err := strconv.Atoi(env("OUTAGE_PAUSE_MS")); err == nil {
		return time.Duration(count) * time.Millisecond
	}
	return time.Minute
}

func start(change func(*mothtrap.Options)) {
	options := mothtrap.Options{URL: env("URL"), Key: env("SERVER_KEY"), OutagePause: outagePause()}
	if change != nil {
		change(&options)
	}
	check(mothtrap.Init(options))
}

func quiet(options *mothtrap.Options) { options.Logger = func(string) {} }

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func flush() { mothtrap.Flush(flushTime) }

// send sends each message with one capture and one flush.
func send(texts ...string) {
	for _, text := range texts {
		mothtrap.CaptureMessage(background, text, mothtrap.LevelInfo)
		flush()
	}
}

func message(text string, change func(*mothtrap.Options)) func() {
	return func() {
		start(change)
		send(text)
	}
}

func series(prefix string, count int) func() {
	return func() {
		start(nil)
		for number := range count {
			send(fmt.Sprint(prefix, " ", number+1))
		}
	}
}

// child runs this program again. The scenario ends it with a panic.
func child(name string, flags ...string) int {
	path, err := os.Executable()
	check(err)
	command := exec.Command(path, append(flags, name)...)
	if err = command.Run(); command.ProcessState == nil {
		check(err)
	}
	return command.ProcessState.ExitCode()
}

func hasFlag(name string) bool {
	for _, argument := range os.Args[1:] {
		if argument == name {
			return true
		}
	}
	return false
}

// crash runs a panic that no code catches, in a child process with the SDK and in one with no SDK.
func crash(name string) {
	switch {
	case hasFlag("--native"):
		panic("contract " + name)
	case hasFlag("--child"):
		start(nil)
		defer mothtrap.Recover()
		panic("contract " + name)
	}
	output["child_exit_code"] = child(name, "--child")
	output["native_exit_code"] = child(name, "--native")
}

func line() int {
	_, _, number, _ := runtime.Caller(1)
	return number
}

func contractFail(text string) string {
	return mothtrap.CaptureError(background, errors.New(text))
}

func contractInner() int {
	mothtrap.CaptureError(background, errors.New("contract frame_names"))
	return line() - 1
}

func contractOuter() (inner, outer int) {
	inner = contractInner()
	return inner, line() - 1
}

func frameNames() {
	start(nil)
	inner, outer := contractOuter()
	flush()
	output["expect"] = map[string]any{"frames": []any{
		map[string]any{"function": "contractInner", "line": inner},
		map[string]any{"function": "contractOuter", "line": outer},
	}}
}

type notFoundError struct{ cause error }

func (notFoundError) Error() string   { return "chain type outer" }
func (e notFoundError) Unwrap() error { return e.cause }

func exceptionChainSource() {
	start(nil)
	inner := errors.New("inner")
	middle := fmt.Errorf("middle: %w", inner)
	chains := []any{}
	for _, one := range []struct {
		err     error
		sources []string
	}{
		{fmt.Errorf("chain wrap outer: %w", inner), []string{"unwrap"}},
		{fmt.Errorf("chain long outer: %w", middle), []string{"unwrap", "unwrap"}},
		{notFoundError{inner}, []string{"unwrap"}},
		{errors.New("chain none outer"), []string{}},
	} {
		mothtrap.CaptureError(background, one.err)
		chains = append(chains, map[string]any{"message": one.err.Error(), "sources": one.sources})
	}
	flush()
	output["expect"] = map[string]any{"chains": chains}
}

func exceptionGroup() {
	start(nil)
	group := errors.Join(errors.New("first"), errors.New("second"))
	mothtrap.CaptureError(background, groupError{group})
	flush()
}

// groupError gives the group of the scenario the message that the scenario needs.
type groupError struct{ error }

func (groupError) Error() string     { return "group" }
func (g groupError) Unwrap() []error { return g.error.(interface{ Unwrap() []error }).Unwrap() }

func inAppRule() {
	start(func(options *mothtrap.Options) {
		options.InAppInclude = []string{driver, "main"}
		options.InAppExclude = []string{driver + "/helper"}
	})
	helperCaller()
	flush()
	output["expect"] = map[string]any{"frames": []any{
		map[string]any{"function": "helperCaller.func1", "in_app": true},
		map[string]any{"function": "Call", "in_app": false},
		map[string]any{"function": "helperCaller", "in_app": true},
		map[string]any{"function": "inAppRule", "in_app": true},
	}}
}

func helperCaller() {
	helper.Call(func() {
		mothtrap.CaptureError(background, errors.New("contract in_app_rule"))
	})
}

func logLevels() {
	start(nil)
	for _, level := range []mothtrap.Level{
		mothtrap.LevelDebug, mothtrap.LevelInfo, mothtrap.LevelWarning, mothtrap.LevelError,
		mothtrap.LevelCritical, mothtrap.LevelFatal,
	} {
		mothtrap.CaptureMessage(background, fmt.Sprintf("A %s message", level), level)
	}
	flush()
}

func messageTemplate() {
	start(nil)
	mothtrap.CaptureMessageWith(background, "Order {order} failed", mothtrap.LevelError, map[string]any{"order": 42})
	flush()
}

// user checks the user that the SDK finds in a request. The request comes from a Unix socket, so it
// has no client address, and the event has only the fields of the user.
func user(change func(*mothtrap.Options)) func() {
	return func() {
		start(change)
		handler := mothtrap.NewHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			mothtrap.CaptureMessage(r.Context(), "User check", mothtrap.LevelInfo)
		}), mothtrap.HandlerOptions{User: func(*http.Request) mothtrap.User {
			return mothtrap.User{ID: "42", Email: "ana@example.com", Name: "Ana"}
		}})
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "@"
		handler.ServeHTTP(httptest.NewRecorder(), request)
		flush()
	}
}

// web runs a server with the handler of the SDK and sends one request to it.
func web(change func(*mothtrap.Options)) func() {
	return func() {
		start(change)
		name := os.Args[len(os.Args)-1]
		mux := http.NewServeMux()
		mux.HandleFunc("POST /checkout/{id}", func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			panic("contract " + name)
		})
		server := httptest.NewUnstartedServer(mothtrap.Handler(mux))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.Start()
		defer server.Close()
		headers, body := webRequest(name)
		request, err := http.NewRequest(http.MethodPost, server.URL+"/checkout/77?coupon=summer", strings.NewReader(body))
		check(err)
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		if response, err := http.DefaultClient.Do(request); err == nil {
			_ = response.Body.Close()
		}
		flush()
	}
}

func breadcrumbsContext() {
	start(nil)
	mothtrap.AddBreadcrumb(background, mothtrap.Breadcrumb{Message: "first step", Category: "app"})
	time.Sleep(2 * time.Millisecond)
	mothtrap.AddBreadcrumb(background, mothtrap.Breadcrumb{Message: "second step", Category: "app"})
	mothtrap.SetTag(background, "contract", "yes")
	mothtrap.SetContext(background, "order", map[string]any{"id": 7})
	send("Breadcrumbs check")
}

func fingerprintOverride() {
	start(nil)
	mothtrap.SetFingerprint(background, "contract-group")
	mothtrap.CaptureError(background, errors.New("first"))
	mothtrap.CaptureError(background, notFoundError{})
	flush()
}

func dedupe() {
	start(nil)
	var last error
	for range 10 {
		last = errors.New("contract dedupe")
		mothtrap.CaptureError(background, last)
	}
	mothtrap.CaptureError(background, last)
	flush()
}

func batching() {
	start(nil)
	for number := range 3 {
		mothtrap.CaptureMessage(background, fmt.Sprint("Item ", number+1), mothtrap.LevelInfo)
	}
	flush()
}

func gzipBody() {
	start(nil)
	mothtrap.SetExtra(background, "text", strings.Repeat("x", 1000))
	mothtrap.SetExtra(background, "more", strings.Repeat("y", 1000))
	send("Large")
}

func invalidKey() {
	var lines atomic.Int64
	start(func(options *mothtrap.Options) {
		options.Key = env("DISABLED_SERVER_KEY")
		options.Logger = func(string) { lines.Add(1) }
	})
	send("Disabled 1", "Disabled 2", "Disabled 3")
	output["sdk_errors"] = lines.Load()
}

func tooLarge() {
	start(nil)
	for number := range 4 {
		ctx := mothtrap.NewScope(background)
		for _, letter := range []string{"a", "b", "c"} {
			mothtrap.SetExtra(ctx, letter, strings.Repeat(letter, 1000))
		}
		mothtrap.CaptureMessage(ctx, fmt.Sprint("Large ", number+1), mothtrap.LevelInfo)
	}
	flush()
}

func payloadBudget() {
	start(nil)
	var deep any = "leaf"
	for index := range 20 {
		deep = map[string]any{fmt.Sprint("level", index): deep}
	}
	wide := map[string]any{}
	for index := range 2000 {
		wide[fmt.Sprint("key", index)] = strings.Repeat("v", 2000)
	}
	mothtrap.SetExtra(background, "deep", deep)
	mothtrap.SetExtra(background, "wide", wide)
	mothtrap.SetExtra(background, "long", strings.Repeat("x", 1_000_000))
	mothtrap.SetExtra(background, "list", make([]int, 10_000))
	send("Budget")
}

func queueJob() {
	start(nil)
	for _, job := range []string{"FirstJob", "SecondJob"} {
		// A worker gives each job its own scope, so no data of one job goes into the next event.
		ctx := mothtrap.NewIsolationScope(background)
		mothtrap.SetContext(ctx, "job", map[string]any{"name": job, "queue": "default", "attempts": 1})
		mothtrap.SetTransaction(ctx, job)
		if job == "FirstJob" {
			mothtrap.AddBreadcrumb(ctx, mothtrap.Breadcrumb{Message: "first-job-crumb", Category: "queue.job"})
		}
		func() {
			defer func() { mothtrap.CapturePanic(ctx, recover()) }()
			panic(job + " failed")
		}()
	}
	flush()
}

func logNoDouble() {
	start(nil)
	logger := slog.New(mothtrap.NewSlogHandler(slog.NewTextHandler(io.Discard, nil), nil))
	failure := errors.New("contract log_no_double")
	mothtrap.CaptureError(background, failure)
	logger.Error("The order failed", "error", failure)
	flush()
}

func sdkNeverThrows() {
	const limit = 2 * time.Second
	cases := []any{}
	for _, one := range [][2]string{{"down", env("DOWN_URL")}, {"slow", env("URL")}, {"html", env("URL")}} {
		// The close of the client before this one is not a part of the measured time.
		mothtrap.Close()
		started, ok := time.Now(), true
		func() {
			defer func() { ok = recover() == nil }()
			err := mothtrap.Init(mothtrap.Options{URL: one[1], Key: env("SERVER_KEY"), Logger: func(string) {}})
			mothtrap.CaptureMessage(background, "Never throws "+one[0], mothtrap.LevelInfo)
			mothtrap.Flush(limit)
			check(err)
		}()
		cases = append(cases, map[string]any{"name": one[0], "ms": time.Since(started).Milliseconds(), "ok": ok})
	}
	output["timeout_ms"], output["cases"] = limit.Milliseconds(), cases
}

func waitForThePause() { time.Sleep(outagePause() + 500*time.Millisecond) }

func outagePaused() {
	start(quiet)
	send("outage first")
	started := time.Now()
	send("outage paused 1", "outage paused 2", "outage paused 3")
	output["paused_ms"] = time.Since(started).Milliseconds()
}

func outageProbe() {
	start(quiet)
	send("outage first")
	waitForThePause()
	send("outage probe", "outage paused 1", "outage paused 2")
}

func outageRecovery() {
	start(quiet)
	send("outage first", "outage paused 1")
	waitForThePause()
	send("outage back 1", "outage back 2", "outage back 3")
}

func outageForeignRefusal() {
	start(quiet)
	send("outage first", "outage paused 1")
	waitForThePause()
	send("outage probe", "outage paused 2")
	waitForThePause()
	send("outage back")
}

func outageQueue() {
	start(quiet)
	mothtrap.CaptureMessage(background, "outage first", mothtrap.LevelInfo)
	var first sync.WaitGroup
	first.Go(flush)
	time.Sleep(200 * time.Millisecond)
	for number := range 3 {
		mothtrap.CaptureMessage(background, fmt.Sprint("outage waiting ", number+1), mothtrap.LevelInfo)
	}
	first.Wait()
	waitForThePause()
	send("outage back")
}

func queueOverflow() {
	const size, count = 5, 30
	start(func(options *mothtrap.Options) { options.MaxQueueSize = size })
	mothtrap.CaptureMessage(background, "queue 0", mothtrap.LevelInfo)
	var first sync.WaitGroup
	first.Go(flush)
	time.Sleep(200 * time.Millisecond)
	started := time.Now()
	for number := 1; number < count; number++ {
		mothtrap.CaptureMessage(background, fmt.Sprint("queue ", number), mothtrap.LevelInfo)
	}
	output["capture_ms"] = time.Since(started).Milliseconds()
	output["queue_size"], output["captured"] = size, count
	first.Wait()
	flush()
}

func scopeIsolation() {
	start(nil)
	var ready, done sync.WaitGroup
	ready.Add(2)
	for _, name := range []string{"a", "b"} {
		done.Go(func() {
			ctx := mothtrap.NewIsolationScope(background)
			mothtrap.SetUser(ctx, mothtrap.User{ID: "task-" + name})
			mothtrap.SetTag(ctx, "task", name)
			mothtrap.AddBreadcrumb(ctx, mothtrap.Breadcrumb{Message: "crumb-" + name})
			ready.Done()
			ready.Wait()
			mothtrap.CaptureMessage(ctx, "scope_isolation "+name, mothtrap.LevelInfo)
		})
	}
	done.Wait()
	send("scope_isolation main")
}

func serverNameOS() {
	start(nil)
	send("server_name_os")
	name, err := os.Hostname()
	check(err)
	output["expect"] = map[string]any{"server_name": name}
}

func sourceContext() {
	start(nil)
	mothtrap.CaptureError(background, errors.New("contract source_context"))
	flush()
	output["expect"] = map[string]any{
		"context_line": `mothtrap.CaptureError(background, errors.New("contract source_context"))`,
	}
}

func scenarios() map[string]func() {
	return map[string]func(){
		"exception_basic":   func() { crash("exception_basic") },
		"handled_exception": func() { start(nil); contractFail("contract handled_exception"); flush() },
		"frame_names":       frameNames,
		"exception_chain": func() {
			start(nil)
			mothtrap.CaptureError(background, fmt.Errorf("outer: %w", errors.New("inner")))
			flush()
		},
		"exception_chain_source": exceptionChainSource,
		"exception_group":        exceptionGroup,
		"in_app_rule":            inAppRule,
		"message_template":       messageTemplate,
		"log_levels":             logLevels,
		"release_environment":    message("Release check", nil),
		"user_default":           user(nil),
		"user_opt_in":            user(func(options *mothtrap.Options) { options.SendUserEmail = true }),
		"request_allow_list":     web(nil),
		"pii_server_scrub": web(func(options *mothtrap.Options) {
			options.RequestBody = mothtrap.RequestBodyAlways
		}),
		"breadcrumbs_context":            breadcrumbsContext,
		"fingerprint_override":           fingerprintOverride,
		"dedupe":                         dedupe,
		"batching":                       batching,
		"gzip":                           gzipBody,
		"idempotent_retry":               message("Retry me", nil),
		"retry_5xx":                      message("Retry me", nil),
		"retry_after":                    message("Retry me later", nil),
		"retry_limit":                    message("Never accepted", quiet),
		"rate_limit":                     series("Limited", 4),
		"unsupported_type":               series("Unsupported", 2),
		"unsupported_type_legacy_header": series("Unsupported", 2),
		"protocol_header":                message("Protocol check", nil),
		"invalid_key":                    invalidKey,
		"too_large":                      tooLarge,
		"payload_budget":                 payloadBudget,
		"queue_job":                      queueJob,
		"log_no_double":                  logNoDouble,
		"sdk_never_throws":               sdkNeverThrows,
		"outage_pause":                   outagePaused,
		"outage_proxy_error":             outagePaused,
		"outage_probe":                   outageProbe,
		"outage_recovery":                outageRecovery,
		"outage_html_answer":             outageRecovery,
		"outage_redirect":                outageRecovery,
		"outage_large_answer":            outageRecovery,
		"outage_retry_after":             outageRecovery,
		"outage_key_refused":             outageRecovery,
		"outage_foreign_refusal":         outageForeignRefusal,
		"outage_queue":                   outageQueue,
		"uncaught_exit_flush":            func() { crash("uncaught_exit_flush") },
		"queue_overflow":                 queueOverflow,
		"scope_isolation":                scopeIsolation,
		"server_name_os":                 serverNameOS,
		"source_context":                 sourceContext,
	}
}

func main() {
	name := os.Args[len(os.Args)-1]
	run := scenarios()[name]
	if run == nil {
		fmt.Fprintln(os.Stderr, "Unknown scenario:", name)
		os.Exit(2)
	}
	run()
	check(json.NewEncoder(os.Stdout).Encode(output))
}
