package mothtrap

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// request is a request that a fake server got.
type request struct {
	moment  time.Time
	header  http.Header
	isGzip  bool
	ids     []string
	payload map[string]any
}

// server answers the requests of the SDK in order. The last answer repeats.
type server struct {
	mutex    sync.Mutex
	requests []request
	answers  []http.HandlerFunc
}

func (s *server) ServeHTTP(writer http.ResponseWriter, r *http.Request) {
	found := request{moment: time.Now(), header: r.Header, isGzip: r.Header.Get("Content-Encoding") == "gzip"}
	reader := io.Reader(r.Body)
	if found.isGzip {
		reader, _ = gzip.NewReader(r.Body)
	}
	_ = json.NewDecoder(reader).Decode(&found.payload)
	items, _ := found.payload["items"].([]any)
	for _, item := range items {
		found.ids = append(found.ids, item.(map[string]any)["id"].(string))
	}
	s.mutex.Lock()
	index := min(len(s.requests), len(s.answers)-1)
	s.requests = append(s.requests, found)
	reply := accept
	if index >= 0 {
		reply = s.answers[index]
	}
	s.mutex.Unlock()
	reply(writer, r)
}

func (s *server) all() []request {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return append([]request(nil), s.requests...)
}

func accept(writer http.ResponseWriter, _ *http.Request) {
	writer.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(writer, `{"protocol":"1.4","accepted":1,"rejected":0,"items":[]}`)
}

// reply gives an answer with a status, a body and headers in pairs.
func reply(status int, body string, headers ...string) http.HandlerFunc {
	return func(writer http.ResponseWriter, _ *http.Request) {
		for index := 0; index < len(headers); index += 2 {
			writer.Header().Set(headers[index], headers[index+1])
		}
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, body)
	}
}

func refusal(code string) string {
	return `{"error":{"code":"` + code + `","message":"The text for ` + code + `."}}`
}

// direct calls the server with no network, so that a test can use the fake time of synctest.
type direct struct{ handler http.Handler }

func (d direct) RoundTrip(r *http.Request) (response *http.Response, err error) {
	defer func() {
		if recover() != nil {
			response, err = nil, errors.New("the connection is closed")
		}
	}()
	recorder := httptest.NewRecorder()
	d.handler.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}

// disconnect is an answer that closes the connection.
func disconnect(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// inFakeTime runs a test against a server, with the fake time of synctest.
func inFakeTime(t *testing.T, options Options, s *server, run func(t *testing.T, log *lines)) {
	t.Helper()
	for _, name := range []string{"RELEASE", "ENABLED", "DEBUG"} {
		t.Setenv("MOTHTRAP_"+name, "")
	}
	synctest.Test(t, func(t *testing.T) {
		log := &lines{}
		options.URL, options.Key, options.Logger = "https://errors.example.com/base/", testKey, log.add
		globalScope = newScope()
		if err := Init(options); err != nil {
			t.Fatal(err)
		}
		current.Load().http.client.Transport = direct{s}
		defer func() {
			Close()
			globalScope = newScope()
		}()
		run(t, log)
	})
}

func send(text string) bool {
	CaptureMessage(background, text, LevelInfo)
	return Flush(time.Hour)
}

func TestTheRequest(t *testing.T) {
	s := &server{}
	inFakeTime(t, Options{}, s, func(t *testing.T, _ *lines) {
		AddIntegration("gin")
		AddIntegration("gin")
		send("small <b>&</b>")
		send(strings.Repeat("large ", 500))
		found := s.all()
		if len(found) != 2 {
			t.Fatalf("got %d requests", len(found))
		}
		for name, want := range map[string]string{
			"Authorization": "Bearer " + testKey, "Content-Type": "application/json", "Mothtrap-Protocol": "1.4",
			"User-Agent": "mothtrap.go/" + Version, "Content-Encoding": "",
		} {
			if got := found[0].header.Get(name); got != want {
				t.Errorf("%s is %q, want %q", name, got, want)
			}
		}
		if found[0].isGzip || !found[1].isGzip {
			t.Error("only a body of more than 1 KiB must have gzip")
		}
		expect(t, found[0].payload, map[string]any{
			"sdk.name": "mothtrap.go", "sdk.version": Version, "sdk.integrations": []any{"gin"},
			"sdk.packages.0.name": "go:github.com/amedina068/mothtrap-go", "sdk.packages.0.version": Version,
			"items.0.type": "event", "items.0.data.message.formatted": "small <b>&</b>", "items.1": nil,
		})
		if text, _ := found[0].payload["sent_at"].(string); !strings.HasSuffix(text, "Z") {
			t.Errorf("sent_at is %q", text)
		}
	})
	s = &server{}
	inFakeTime(t, Options{DisableCompression: true}, s, func(t *testing.T, _ *lines) {
		send(strings.Repeat("large ", 500))
		if s.all()[0].isGzip {
			t.Error("the body has gzip")
		}
	})
}

func TestRetries(t *testing.T) {
	const wait = "Retry-After"
	cases := map[string]struct {
		answers  []http.HandlerFunc
		options  Options
		requests int
		// waits are the longest waits before each retry.
		waits    []time.Duration
		isPaused bool
	}{
		"network":          {[]http.HandlerFunc{disconnect}, Options{}, 4, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, true},
		"500 then 202":     {[]http.HandlerFunc{reply(500, refusal("internal_error")), accept}, Options{}, 2, []time.Duration{time.Second}, false},
		"408":              {[]http.HandlerFunc{reply(408, ""), reply(502, ""), reply(503, ""), reply(504, "")}, Options{}, 4, nil, true},
		"no retry of 501":  {[]http.HandlerFunc{reply(501, "")}, Options{}, 1, nil, true},
		"no retries":       {[]http.HandlerFunc{reply(500, "")}, Options{MaxRetries: -1}, 1, nil, true},
		"short header":     {[]http.HandlerFunc{reply(503, "", wait, "3"), accept}, Options{}, 2, []time.Duration{3 * time.Second}, false},
		"long header":      {[]http.HandlerFunc{reply(503, "", wait, "11"), accept}, Options{}, 1, nil, true},
		"the total time":   {[]http.HandlerFunc{reply(503, "", wait, "8")}, Options{}, 2, []time.Duration{8 * time.Second}, true},
		"no retry of 400":  {[]http.HandlerFunc{reply(400, refusal("invalid_json"))}, Options{}, 1, nil, false},
		"no retry of 422":  {[]http.HandlerFunc{reply(422, refusal("no_item_accepted"))}, Options{}, 1, nil, false},
		"429 with a time":  {[]http.HandlerFunc{reply(429, refusal("rate_limited"), wait, "2"), accept}, Options{}, 2, []time.Duration{2 * time.Second}, false},
		"429 with no time": {[]http.HandlerFunc{reply(429, refusal("rate_limited")), accept}, Options{}, 1, nil, false},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			s := &server{answers: test.answers}
			inFakeTime(t, test.options, s, func(t *testing.T, _ *lines) {
				send("x")
				found := s.all()
				if len(found) != test.requests {
					t.Fatalf("got %d requests, want %d", len(found), test.requests)
				}
				for index := range found[1:] {
					if found[index].ids[0] != found[index+1].ids[0] {
						t.Error("a retry has another id")
					}
					if test.waits != nil && found[index+1].moment.Sub(found[index].moment) > test.waits[index] {
						t.Errorf("the wait %d is %v", index, found[index+1].moment.Sub(found[index].moment))
					}
				}
				if got := current.Load().state.isPaused(); got != test.isPaused {
					t.Errorf("paused is %v", got)
				}
			})
		})
	}
}

func TestTheOutagePause(t *testing.T) {
	s := &server{answers: []http.HandlerFunc{reply(500, ""), reply(500, ""), accept}}
	inFakeTime(t, Options{MaxRetries: -1}, s, func(t *testing.T, log *lines) {
		send("first")
		if log.text() != "[mothtrap] The send to errors.example.com failed. The cause is the answer 500. "+
			"The SDK drops all events for 60 seconds." {
			t.Errorf("the log is %q", log.text())
		}
		for range 5 {
			if CaptureMessage(background, "paused", LevelInfo) != "" {
				t.Error("the SDK took an event in a pause")
			}
		}
		time.Sleep(59 * time.Second)
		send("paused")
		if count := len(s.all()); count != 1 {
			t.Fatalf("got %d requests in the pause", count)
		}
		// The first send after the pause is a probe. It fails, so a new pause starts.
		time.Sleep(time.Second)
		current.Load().http.maxRetries = 3
		send("probe")
		if count := len(s.all()); count != 2 {
			t.Fatalf("the probe has %d requests", count-1)
		}
		send("paused")
		time.Sleep(time.Minute)
		send("back")
		send("again")
		found := s.all()
		if len(found) != 4 || at(found[2].payload, "items.0.data.message.formatted") != "back" {
			t.Fatalf("got %d requests", len(found))
		}
		if current.Load().state.needsProbe() {
			t.Error("the probe did not end")
		}
		if log.count("failed") != 2 {
			t.Errorf("the log is %q", log.text())
		}
	})
}

func TestTheItemsInTheQueueOfAnOutage(t *testing.T) {
	var isBlocked chan struct{}
	s := &server{answers: []http.HandlerFunc{func(writer http.ResponseWriter, r *http.Request) {
		<-isBlocked
		reply(500, "")(writer, r)
	}, accept}}
	inFakeTime(t, Options{MaxRetries: -1}, s, func(t *testing.T, _ *lines) {
		// A channel of the fake time must come from this function.
		isBlocked = make(chan struct{})
		CaptureMessage(background, "first", LevelInfo)
		time.Sleep(6 * time.Second)
		for range 60 {
			CaptureMessage(background, "waiting", LevelInfo)
		}
		close(isBlocked)
		if !Flush(time.Second) {
			t.Error("the queue is not empty")
		}
		time.Sleep(2 * time.Minute)
		send("new")
		found := s.all()
		if len(found) != 2 || at(found[1].payload, "items.0.data.message.formatted") != "new" || len(found[1].ids) != 1 {
			t.Errorf("the SDK sent old events: %d requests", len(found))
		}
	})
}

func TestTheAnswersThatAreNotFromMothtrap(t *testing.T) {
	long := strings.Repeat(" ", maxAnswerBytes) + `{"items":[]}`
	cases := map[string]struct {
		answer http.HandlerFunc
		want   string
		length int
	}{
		"HTML":          {reply(200, "<html>"), "the answer 200, which is not from Mothtrap", 60},
		"no items":      {reply(202, `{"ok":true}`), "the answer 202, which is not from Mothtrap", 60},
		"a long answer": {reply(202, long), "the answer 202, which is not from Mothtrap", 60},
		"a redirect": {
			reply(302, "", "Location", "https://ana:hunter2@login.example.com/?next=1"),
			"the answer 302, a redirect to login.example.com. The SDK does not follow a redirect", 60,
		},
		"a redirect to a path":   {reply(301, "", "Location", "/login"), "a redirect to the same host", 60},
		"a redirect to no place": {reply(304, ""), "a redirect to no address", 60},
		"403 of a proxy":         {reply(403, "<html>"), "the answer 403, which is not from Mothtrap", 60},
		"404 of a proxy": {
			reply(404, ""), "the answer 404, which is not from Mothtrap. The server is older than v0.4.0, or the URL is wrong", 60,
		},
		"a wait":      {reply(401, "", "Retry-After", "600"), "the answer 401", 600},
		"a long wait": {reply(500, "", "Retry-After", "99999999999999999999"), "the answer 500", 3600},
		"a date":      {reply(503, "", "Retry-After", "Sat, 01 Jan 2000 00:05:00 GMT"), "the answer 503", 300},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			s := &server{answers: []http.HandlerFunc{test.answer}}
			inFakeTime(t, Options{MaxRetries: -1}, s, func(t *testing.T, log *lines) {
				send("x")
				want := fmt.Sprintf("%s. The SDK drops all events for %d seconds.", test.want, test.length)
				if !strings.Contains(log.text(), test.want) || !strings.HasSuffix(log.text(), want[len(test.want):]) {
					t.Errorf("the log is %q", log.text())
				}
				if strings.Contains(log.text(), "hunter2") {
					t.Error("the log has a password")
				}
				if CaptureMessage(background, "x", LevelInfo) != "" || len(s.all()) != 1 {
					t.Error("the SDK is not in a pause")
				}
			})
		})
	}
}

func TestARefusedKey(t *testing.T) {
	for _, test := range []struct {
		status    int
		code, fix string
	}{
		{401, "missing_key", "Set the option Key (MOTHTRAP_KEY)"},
		{403, "invalid_key", "Copy the current server key"},
		{403, "a_new_code", "Read the answer of the server."},
		{404, "unknown_version", "Upgrade the server."},
		{405, "method_not_allowed", "Read the answer of the server."},
	} {
		t.Run(test.code, func(t *testing.T) {
			s := &server{answers: []http.HandlerFunc{reply(test.status, refusal(test.code)), accept}}
			inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
				send("x")
				time.Sleep(9 * time.Minute)
				send("x")
				if len(s.all()) != 1 || CaptureMessage(background, "x", LevelInfo) != "" {
					t.Error("the client is not off")
				}
				want := fmt.Sprintf("The server refused the batch with %d %s (The text for %s.). The SDK sends nothing more for 10 minutes. ",
					test.status, test.code, test.code)
				if !strings.Contains(log.text(), want) || !strings.Contains(log.text(), test.fix) || log.count("\n") != 0 {
					t.Errorf("the log is %q", log.text())
				}
				time.Sleep(time.Minute)
				send("x")
				if len(s.all()) != 2 {
					t.Error("the client did not start again")
				}
			})
		})
	}
}

func TestRateLimits(t *testing.T) {
	const header = "Mothtrap-Rate-Limits"
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		blocks time.Duration
		lines  int
	}{
		"event":          {reply(202, `{"items":[]}`, header, "30:event:project:quota"), 30 * time.Second, 1},
		"all":            {reply(202, `{"items":[]}`, header, "20::key"), 20 * time.Second, 1},
		"other type":     {reply(202, `{"items":[]}`, header, "30:deploy:project:unsupported"), 0, 0},
		"the old header": {reply(202, `{"items":[]}`, "Rustybar-Rate-Limits", "15:event;deploy:project"), 15 * time.Second, 1},
		"bad entries":    {reply(202, `{"items":[]}`, header, "x:event:project, 5, -1:event:key"), 0, 0},
		"429":            {reply(429, refusal("spool_full"), "Retry-After", "40"), 40 * time.Second, 1},
		"429, no time":   {reply(429, refusal("busy")), time.Minute, 1},
		"429, a header":  {reply(429, refusal("rate_limited"), "Retry-After", "40", header, "50:event:key"), 50 * time.Second, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := &server{answers: []http.HandlerFunc{test.answer, accept}}
			inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
				send("x")
				if got := current.Load().state.blockedFor(itemEvent); got != test.blocks {
					t.Errorf("the block is %v, want %v", got, test.blocks)
				}
				if got := log.count("The server errors.example.com limits the events."); got != test.lines {
					t.Errorf("the log is %q", log.text())
				}
				if isTaken := CaptureMessage(background, "x", LevelInfo) != ""; isTaken != (test.blocks == 0) {
					t.Errorf("taken is %v", isTaken)
				}
				time.Sleep(test.blocks)
				send("x")
				if len(s.all()) != 2 {
					t.Errorf("got %d requests", len(s.all()))
				}
			})
		})
	}
}

func TestALargeBatchSplitsOneTime(t *testing.T) {
	s := &server{answers: []http.HandlerFunc{reply(413, refusal("body_too_large"))}}
	inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
		for range 5 {
			CaptureMessage(background, "x", LevelInfo)
		}
		Flush(time.Hour)
		var sizes []int
		for _, found := range s.all() {
			sizes = append(sizes, len(found.ids))
		}
		if fmt.Sprint(sizes) != "[5 2 3]" {
			t.Errorf("the batches have the sizes %v", sizes)
		}
		if log.text() != "[mothtrap] The server answered 413 body_too_large. The SDK dropped the batch." {
			t.Errorf("the log is %q", log.text())
		}
	})
}

func TestSplitItems(t *testing.T) {
	small := make([]Item, 250)
	if chunks := splitItems(small); len(chunks) != 3 || len(chunks[0]) != 100 || len(chunks[2]) != 50 {
		t.Errorf("got %d chunks", len(chunks))
	}
	large := make([]Item, 12)
	for index := range large {
		large[index].Data = make([]byte, 1<<20)
	}
	if chunks := splitItems(large); len(chunks) != 3 || len(chunks[0]) != 5 {
		t.Errorf("got %d chunks", len(chunks))
	}
	if splitItems(nil) != nil {
		t.Error("no items give a chunk")
	}
}

func TestARejectedItem(t *testing.T) {
	s := &server{answers: []http.HandlerFunc{
		reply(202, `{"items":[{"id":"a","status":"rejected","error":{"code":"invalid_item"}}]}`),
	}}
	inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
		send("x")
		if log.text() != "[mothtrap] The server refused 1 event. The cause is invalid_item." {
			t.Errorf("the log is %q", log.text())
		}
	})
}

func TestBatches(t *testing.T) {
	s := &server{}
	inFakeTime(t, Options{}, s, func(t *testing.T, _ *lines) {
		started := time.Now()
		CaptureMessage(background, "x", LevelInfo)
		time.Sleep(time.Second)
		CaptureMessage(background, "x", LevelInfo)
		time.Sleep(3999 * time.Millisecond)
		if len(s.all()) != 0 {
			t.Error("the batch left before 5 seconds")
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		found := s.all()
		if len(found) != 1 || len(found[0].ids) != 2 || found[0].moment.Sub(started) != 5*time.Second {
			t.Fatalf("got %d requests", len(found))
		}
		for range 120 {
			CaptureMessage(background, "x", LevelInfo)
		}
		synctest.Wait()
		if found = s.all(); len(found) != 3 || len(found[1].ids) != 50 {
			t.Errorf("got %d requests after 120 events", len(found))
		}
		Flush(time.Hour)
		if found = s.all(); len(found) != 4 || len(found[3].ids) != 20 {
			t.Errorf("got %d requests after the flush", len(found))
		}
	})
}

func TestALargeBatchLeavesAtOnce(t *testing.T) {
	s := &server{}
	inFakeTime(t, Options{}, s, func(t *testing.T, _ *lines) {
		wide := map[string]any{}
		for index := range 100 {
			wide[fmt.Sprint(index)] = strings.Repeat("x", 1000)
		}
		SetExtra(background, "wide", wide)
		for range 11 {
			CaptureMessage(background, "x", LevelInfo)
		}
		synctest.Wait()
		if found := s.all(); len(found) != 1 {
			t.Errorf("got %d requests", len(found))
		}
	})
}

func TestTheQueueHasALimit(t *testing.T) {
	var isBlocked chan struct{}
	s := &server{answers: []http.HandlerFunc{func(writer http.ResponseWriter, r *http.Request) {
		<-isBlocked
		accept(writer, r)
	}}}
	inFakeTime(t, Options{MaxQueueSize: 5, Debug: true}, s, func(t *testing.T, log *lines) {
		isBlocked = make(chan struct{})
		taken := 0
		CaptureMessage(background, "x", LevelInfo)
		time.Sleep(6 * time.Second)
		started := time.Now()
		for range 20 {
			if CaptureMessage(background, "x", LevelInfo) != "" {
				taken++
			}
		}
		if taken != 4 || time.Since(started) != 0 {
			t.Errorf("the queue took %d events in %v", taken, time.Since(started))
		}
		if log.count("The queue of the SDK is full. The SDK dropped the event.") != 16 {
			t.Errorf("the log is %q", log.text())
		}
		close(isBlocked)
		Flush(time.Hour)
		if CaptureMessage(background, "x", LevelInfo) == "" {
			t.Error("the empty queue takes no event")
		}
	})
}

func TestTheQueueHasALimitOfBytes(t *testing.T) {
	s := &server{}
	inFakeTime(t, Options{MaxQueueBytes: 3000}, s, func(t *testing.T, _ *lines) {
		large := strings.Repeat("x ", 2000)
		if CaptureMessage(background, large, LevelInfo) == "" {
			t.Error("an empty queue must take each event")
		}
		if CaptureMessage(background, "x", LevelInfo) != "" {
			t.Error("the full queue took an event")
		}
		Flush(time.Hour)
		if CaptureMessage(background, "x", LevelInfo) == "" {
			t.Error("the empty queue takes no event")
		}
	})
}

// The queue has space at the first check, but the event does not fit. The SDK did not send the error,
// so the log line of the same error must go out.
func TestAnErrorThatTheQueueRefusedIsNotARepeat(t *testing.T) {
	inFakeTime(t, Options{MaxQueueBytes: 3000}, &server{}, func(t *testing.T, _ *lines) {
		failure := errors.New(strings.Repeat("x ", 1000))
		if CaptureMessage(background, "x", LevelInfo) == "" {
			t.Error("the empty queue takes no event")
		}
		if CaptureError(background, failure) != "" {
			t.Error("the queue took an event that does not fit")
		}
		Flush(time.Hour)
		if CaptureError(background, failure) == "" {
			t.Error("the second place did not send the error")
		}
		if CaptureError(background, failure) != "" {
			t.Error("the third place sent the same error again")
		}
	})
}

func TestFlushAndClose(t *testing.T) {
	t.Run("flush has a time limit", func(t *testing.T) {
		var isBlocked chan struct{}
		s := &server{answers: []http.HandlerFunc{func(writer http.ResponseWriter, r *http.Request) {
			<-isBlocked
			accept(writer, r)
		}}}
		inFakeTime(t, Options{}, s, func(t *testing.T, _ *lines) {
			isBlocked = make(chan struct{})
			CaptureMessage(background, "x", LevelInfo)
			started := time.Now()
			if Flush(3*time.Second) || time.Since(started) != 3*time.Second {
				t.Errorf("the flush took %v", time.Since(started))
			}
			if Flush(0) {
				t.Error("a flush with no time must return false")
			}
			close(isBlocked)
			if !Flush(time.Second) {
				t.Error("the flush did not end")
			}
		})
	})
	t.Run("close sends the last events", func(t *testing.T) {
		s := &server{}
		inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
			CaptureMessage(background, "x", LevelInfo)
			if !Close() || len(s.all()) != 1 || log.text() != "" {
				t.Errorf("got %d requests and the log %q", len(s.all()), log.text())
			}
			if CaptureMessage(background, "x", LevelInfo) != "" {
				t.Error("a closed client took an event")
			}
		})
	})
	t.Run("close tells about a loss", func(t *testing.T) {
		s := &server{answers: []http.HandlerFunc{reply(503, "", "Retry-After", "9")}}
		inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
			CaptureMessage(background, "x", LevelInfo)
			CaptureMessage(background, "x", LevelInfo)
			started := time.Now()
			if Close() || time.Since(started) != 2*time.Second {
				t.Errorf("the close took %v", time.Since(started))
			}
			want := "[mothtrap] The SDK stopped before it sent 2 events to errors.example.com. " +
				"The cause is the answer 503. The SDK does not send them later."
			if log.text() != want {
				t.Errorf("the log is %q", log.text())
			}
		})
	})
	t.Run("a panic waits one time", func(t *testing.T) {
		s := &server{answers: []http.HandlerFunc{reply(503, "", "Retry-After", "9")}}
		inFakeTime(t, Options{}, s, func(t *testing.T, log *lines) {
			started := time.Now()
			func() {
				defer func() { _ = recover() }()
				defer Close()
				defer Recover()
				panic("x")
			}()
			if time.Since(started) != 2*time.Second || log.count("before it sent 1 event") != 1 {
				t.Errorf("the end took %v, and the log is %q", time.Since(started), log.text())
			}
		})
	})
	t.Run("close does not wait in a pause", func(t *testing.T) {
		s := &server{answers: []http.HandlerFunc{reply(500, "")}}
		inFakeTime(t, Options{MaxRetries: -1}, s, func(t *testing.T, log *lines) {
			send("x")
			CaptureMessage(background, "x", LevelInfo)
			started := time.Now()
			Close()
			if time.Since(started) != 0 || log.count("before it sent 2 events") != 1 {
				t.Errorf("the close took %v, and the log is %q", time.Since(started), log.text())
			}
		})
	})
}

type brokenTransport struct{ err error }

func (b brokenTransport) Send(context.Context, []Item) error {
	if b.err == nil {
		panic("the transport has a fault")
	}
	return b.err
}

func TestATransportOfTheAppCanFail(t *testing.T) {
	for want, transport := range map[string]Transport{
		"The transport had a panic. The SDK dropped the batch.": brokenTransport{},
		"The transport failed: no disk":                         brokenTransport{errors.New("no disk")},
	} {
		log := &lines{}
		start(t, Options{Transport: transport, Logger: log.add})
		CaptureMessage(background, "x", LevelInfo)
		if !Flush(5 * time.Second) {
			t.Error("the flush did not end")
		}
		Close()
		if !strings.Contains(log.text(), want) || log.count("The cause is an error of the transport.") != 1 {
			t.Errorf("the log is %q", log.text())
		}
	}
}

func TestTheNetwork(t *testing.T) {
	s := &server{}
	web := httptest.NewServer(s)
	defer web.Close()
	log := &lines{}
	launch(t, Options{URL: web.URL, Key: testKey, Logger: log.add})
	for index := range 120 {
		CaptureMessage(background, fmt.Sprint(index), LevelInfo)
	}
	if !Flush(20 * time.Second) {
		t.Fatal("the flush did not end")
	}
	ids := map[string]bool{}
	for _, found := range s.all() {
		for _, id := range found.ids {
			ids[id] = true
		}
	}
	if len(ids) != 120 || log.text() != "" {
		t.Errorf("the server got %d events, and the log is %q", len(ids), log.text())
	}
	Close()
	web.CloseClientConnections()
	checkGoroutines(t)
}

func TestARedirectNeverGetsTheKey(t *testing.T) {
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	web := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer web.Close()
	log := &lines{}
	launch(t, Options{URL: web.URL, Key: testKey, Logger: log.add})
	CaptureMessage(background, "x", LevelInfo)
	Flush(20 * time.Second)
	if len(got) != 0 || log.count("a redirect to 127.0.0.1. The SDK does not follow a redirect") != 1 {
		t.Errorf("the other server got %v, and the log is %q", got, log.text())
	}
}

func TestASlowServer(t *testing.T) {
	stop := make(chan struct{})
	for name, answer := range map[string]http.HandlerFunc{
		"no answer": func(http.ResponseWriter, *http.Request) { <-stop },
		"slow body": func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusAccepted)
			_ = http.NewResponseController(writer).Flush()
			<-stop
		},
	} {
		t.Run(name, func(t *testing.T) {
			web := httptest.NewServer(answer)
			log := &lines{}
			launch(t, Options{URL: web.URL, Key: testKey, Logger: log.add, Timeout: 200 * time.Millisecond, MaxRetries: -1})
			started := time.Now()
			CaptureMessage(background, "x", LevelInfo)
			if took := time.Since(started); took > 2*time.Second {
				t.Errorf("the capture took %v", took)
			}
			if !Flush(20 * time.Second) {
				t.Error("the flush did not end")
			}
			if log.count("The cause is a timeout.") != 1 {
				t.Errorf("the log is %q", log.text())
			}
			web.CloseClientConnections()
		})
	}
	close(stop)
}

func TestCloseStopsARequest(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	log := &lines{}
	launch(t, Options{URL: web.URL, Key: testKey, Logger: log.add, ShutdownTimeout: 100 * time.Millisecond})
	CaptureMessage(background, "x", LevelInfo)
	started := time.Now()
	if Close() || time.Since(started) > 3*time.Second {
		t.Errorf("the close took %v", time.Since(started))
	}
	checkGoroutines(t)
	if log.count("The SDK stopped before it sent 1 event to 127.0.0.1. The cause is that the send did not end in time.") != 1 {
		t.Errorf("the log is %q", log.text())
	}
	web.CloseClientConnections()
}

func TestAnUnknownCertificate(t *testing.T) {
	web := httptest.NewTLSServer(&server{})
	defer web.Close()
	web.Config.ErrorLog = nil
	log := &lines{}
	launch(t, Options{URL: web.URL, Key: testKey, Logger: log.add, MaxRetries: -1})
	CaptureMessage(background, "x", LevelInfo)
	Flush(20 * time.Second)
	if log.count("The cause is a network error (") != 1 || log.count("certificate") == 0 {
		t.Errorf("the log is %q", log.text())
	}
}

func TestNetworkCause(t *testing.T) {
	for want, err := range map[string]error{
		"a timeout": &net.OpError{Op: "dial", Err: context.DeadlineExceeded},
		"a network error (invalid proxy address \"http://[Filtered]@proxy.example:1\")": errors.New(
			`invalid proxy address "http://ana:hunter2@proxy.example:1"`),
	} {
		if got := networkCause(err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	launch(t, Options{URL: "https://errors.example.com", Key: testKey, Logger: func(string) {}, MaxRetries: -1})
	current.Load().http.client.Transport = failing{errors.New("no route")}
	send("x")
	if got := current.Load().state.getCause(); got != "a network error (no route)" {
		t.Errorf("got %q", got)
	}
}
