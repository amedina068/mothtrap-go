package scrub

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests show that a hostile text cannot make a rule read the same characters many times, and that no text
// goes out half read.

// hookWork calls the function for each new work, until the end of the test.
func hookWork(t *testing.T, hook func(text string, w *work)) {
	testHookWork = hook
	t.Cleanup(func() { testHookWork = nil })
}

// limitTime changes the time limit of an event. A test for the limit of characters needs a long time, because the
// computer can be slow.
func limitTime(t *testing.T, limit time.Duration) {
	before := maxTime
	maxTime = limit
	t.Cleanup(func() { maxTime = before })
}

// The tests join two and three of these parts.
var hostileParts = []string{
	"'",
	"''",
	`"`,
	`""`,
	`\`,
	`\"`,
	`\'`,
	"{",
	"}",
	"[",
	"]",
	"(",
	"=",
	":",
	"password",
	"password:",
	"password=",
	"cookie: ",
	"code",
	" ",
	"\n",
	"a",
}

// The tests join two of all the parts.
var moreHostileParts = []string{
	"`",
	")",
	"\t",
	"1",
	"4 ",
	"é",
	"=>",
	":=",
	"&",
	",",
	";",
	"<",
	"</a>",
	"<a>",
	"<password>",
	"@",
	"%40",
	".",
	"--",
	"--password ",
	"://",
	`"password":`,
	"-----BEGIN PRIVATE KEY-----",
	"authorization: digest ",
	"a:",
	"token:",
	"eyJa.",
	"basic ",
	"$2",
	"\u0000",
	"0 ",
	"-",
}

// Each of these texts took a time that grew with the square of its size in a version of a rule, or it puts a
// value in a value.
var foundHostileTexts = []string{
	"code=:",
	`"key":{`,
	`"key":["a",`,
	`"key":"a",`,
	`key='key="`,
	`\"key\":{\"a\":`,
	`"password","`,
	`"password", 'a',`,
	`"password", r#"`,
	`"token","token",`,
	`"a",r#"`,
	`"key",r#"`,
	`"password",r#"password",`,
	"//a:b@c:1,",
	"token:1a[Filtered]",
	"x-api-key:[Filtered]",
	"x-api-key:$argon2id$",
	"authorization:[Filtered]",
	"cookie:x; a=[Filtered]",
	"--token)=(",
	"token:token:1a",
	`a="`,
	"secretary",
	"dssn=",
	"url=https://a/?",
	"url='https://a/?token=",
	`{"url":"https:\/\/a\/?`,
	`token=" `,
	`token=\" token=" `,
	`"token=' `,
	"''password:",
	"password:''",
	"password=''",
	"password='a'b",
	"password='a'b''",
	"cookie: ''",
	"x-api-key: ''",
	"a=''x ",
	`"token":a="b`,
	`"token":"a":`,
	"pin=(",
	"-----BEGIN PRIVATE KEY-----a",
	"%40a-a",
	"code=a&",
	"'code'='a',",
	"a:b@",
	"a:b@a.",
	"https://a",
	"https://a:b/",
	"/services/T",
	"https://hook.make.com/",
	"4111 ",
	"null",
	"token:null",
	`"session":{`,
	`"auth":{"value":`,
	`"post":{"code":"a",`,
	`{"post":{"code":1,"state":`,
	`"auth":{"access":`,
	`"token_name":[`,
	`"token_name":"`,
	"token_name='",
	`"errors":{"password":[`,
	`"password":"a b c",`,
	`"pin":{"value":`,
	"passwd:",
	"passwd:a,",
	"passwd:a@",
	"password=a,b=",
	"password=@",
	"password=a&b@c,",
	"passcode:a,b@c.dd,",
	"[password]=>a@",
	"secret:[Filtered]@",
	`"token_usage":{`,
	`"token_usage":{"a":1},`,
}

// These are the starts of a text, before one part many times.
var hostileStarts = []string{
	"",
	`password="`,
	`{"password":[`,
	`{"a":"`,
	"token:",
	"authorization: digest ",
}

// readerOf returns a function that tells how many times the searches of the rules read one text, in hundredths. A
// short text counts as a text of 256 bytes. There is no limit, so a test finds the fault and not the limit.
func readerOf(t *testing.T) func(events ...fields) int {
	const short = 256
	type reading struct {
		work *work
		size int
	}
	var readings []reading
	hookWork(t, func(text string, w *work) {
		w.limit = math.MaxInt
		readings = append(readings, reading{w, max(len(text), short)})
	})
	s := New(Options{})
	return func(events ...fields) int {
		readings = readings[:0]
		for _, event := range events {
			s.Event(event)
		}
		most := 0
		for _, reading := range readings {
			most = max(most, reading.work.read*100/reading.size)
		}
		return most
	}
}

// eventsWith returns events with the text in each place that has its own way to the rules.
func eventsWith(text string) []fields {
	return []fields{
		{
			"message": fields{"formatted": text},
			"request": fields{
				"url": "https://a.test/?q=" + text, "headers": fields{"X-Note": `password="` + text}, "body": text,
			},
		},
		{
			"extra":      fields{"json": `{"a": ` + text, "string": `"` + text + `"`},
			"request":    fields{"body": "[" + text},
			"stacktrace": fields{"frames": []any{fields{"context": fields{"line": text}}}},
		},
	}
}

// With the variable MOTHTRAP_SCRUB_FULL, the test reads all the texts. Else it reads one of ten.
func TestNoHostileTextIsReadManyTimes(t *testing.T) {
	const most = 1000
	type unit struct{ start, text string }
	var units []unit
	for _, text := range foundHostileTexts {
		units = append(units, unit{"", text})
	}
	every, count := 10*slowdown, 0
	if os.Getenv("MOTHTRAP_SCRUB_FULL") != "" {
		every = 1
	}
	add := func(text string) {
		if count++; count%every == 0 {
			units = append(units, unit{"", text})
		}
	}
	for _, first := range hostileParts {
		for _, second := range hostileParts {
			for _, third := range hostileParts {
				add(first + second + third)
			}
		}
	}
	all := slices.Concat(hostileParts, moreHostileParts)
	for _, first := range all {
		for _, start := range hostileStarts {
			units = append(units, unit{start, first})
		}
		for _, second := range all {
			add(first + second)
		}
	}
	reads := readerOf(t)
	for _, unit := range units {
		text := unit.start + strings.Repeat(unit.text, (384+len(unit.text)-1)/len(unit.text))
		if found := reads(eventsWith(text)...); found > most {
			t.Errorf("%q %q: %d", unit.start, unit.text, found)
		}
	}
	t.Logf("%d texts", len(units))
}

// Each form of a quote walks back over all the quotes at the start. The time grows faster than the text, so the
// limit must stop it.
func TestAWalkOverAdjacentQuotesIsCounted(t *testing.T) {
	var text strings.Builder
	text.WriteString("x " + strings.Repeat("'", 8*1024))
	for slashes := 1; slashes < 60; slashes++ {
		quote := strings.Repeat(`\`, slashes) + "'"
		text.WriteString("password=" + quote + " " + quote + "y ")
	}
	reads := readerOf(t)
	if found := reads(fields{"extra": fields{"a": text.String()}}); found <= maxReads*100 {
		t.Error(found)
	}
}

func TestAUsualTextIsReadAFewTimes(t *testing.T) {
	reads := readerOf(t)
	for _, line := range []string{
		`{"id": 7, "user": {"name": "O'Brien", "password": "x"}, "note": "it's \"ok\"", "code": 3},`,
		"INSERT INTO `users` (`id`, `password`, `bio`) VALUES (7, '$2y$12$abc', 'it''s', '', NULL);\n",
		"UPDATE users SET password = '', token = 'a''b' WHERE id = 7 AND session_id = '';\n",
		"DB_PASSWORD= APP_KEY=base64:7 password: '' token=\"\" cookie: a=b; c=7; key=7 code: 7\n",
		"#7 /app/vendor/laravel/src/Foo.php(12): Illuminate\\\\Foo->bar(Object(Closure), 'key', Array)\n",
		`function(e,t){var n=e.key,r={token:t,code:"a"};return n===r.code?e["key"]:t(n,'x')}`,
		"<a href=\"/reset?token=1&amp;key=2\" class='key'>it's a <code>key</code></a>\n",
		"{reads} {line}",
		"time=2026-12-28T10:00:00Z level=ERROR msg=\"payment failed\" token=abc err=\"dial tcp: i/o timeout\" id=7\n",
		"panic: runtime error [recovered]\n\tmain.(*server).pay(0xc000010000, {0x1, 0x2})\n\t\t/app/main.go:12 +0x1d\n",
	} {
		// The rules read a text of this size in the limit of an event.
		if found := reads(eventsWith(strings.Repeat(line, 4*1024/len(line)))...); found >= 500 {
			t.Errorf("%d: %s", found, line)
		}
	}
}

// The limit can stop the rules at each byte. The text after that point must not stay.
func TestATextOverTheLimitKeepsNoSecret(t *testing.T) {
	var texts []string
	// The search for a sign jumps over "::" and "==".
	for _, jump := range []string{"", "a::b ", "a == b ", "a::b === c "} {
		for _, text := range []string{
			`a=1 b: 2 password="hunter2" x`,
			"password='a'b' secret=hunter2 token: 'hunter2'",
			`{"a": 1, "b": {"password": "hunter2"}, "token": hunter2, "c": 2}`,
			`{"a": "{\"b\": 1, \"password\": \"hunter2\"}"} password="hunter2"`,
			`"token": a {"pin":"hunter2"}`,
			"<a>1</a> <password>hunter2</password>",
			"cmd --a 1 --password hunter2 '--token=hunter2 b'",
			"Authorization: Digest a=hunter2 b=hunter2",
			"Key (a, token)=(1, hunter2)",
			"a%40a.test hunter2%40a.test",
			"code=1&code=hunter2&a=1",
			"grant_type=1 code=hunter2",
			"https://a.test/#key=hunter2",
			"map[A:[b] Cookie:[hunter2] X-Api-Key:[hunter2]]",
			"-----BEGIN PRIVATE" + " KEY-----hunter2hunter2hunter2-----END PRIVATE" + " KEY-----",
		} {
			texts = append(texts, jump+text)
		}
	}
	// Only JSON text tells the parent of "code".
	texts = append(texts, `{"post": {"code": "hunter2", "state": 1}, "auth": {"token": "hunter2"}}`)
	limit := 0
	hookWork(t, func(_ string, w *work) { w.limit = limit })
	s := New(Options{})
	for _, text := range texts {
		for limit = 0; limit < len(text)*8; limit++ {
			event := fields{
				"message": fields{"formatted": text}, "request": fields{"body": "[" + text},
				"extra": fields{"a": `{"a": ` + text},
			}
			s.Event(event)
			if out := asJSON(event); strings.Contains(out, "hunter2") {
				t.Fatalf("%d %s\n%s", limit, text, out)
			}
			if limit > 2*len(text) {
				limit += 6
			}
		}
	}
}

// slowest is the longest time for a hostile text with no limit, on a computer with much other work. A rule that
// reads a long text again for each of its parts needs many minutes.
const slowest = 20 * time.Second

func checkTime(t *testing.T, name string, work func()) {
	t.Helper()
	start := time.Now()
	work()
	if spent := time.Since(start); spent > slowest {
		t.Errorf("%s: %s", name, spent)
	}
}

func TestALongTextTakesALinearTime(t *testing.T) {
	r := rulesOf(sdkMode)
	for _, unit := range []string{
		"a://", "a://b:c@d", "a://b:c@d/", "a://b:c/", "a://b:c@d,", "://a:b?@", "a:b@c,", "a:b@c.dd,", ":a@b.cc;",
		"a%3A%2F%2F", "a%3A%2F%2Fb%3Ac%40d%2F", "%25", "%2540", "%3Aa%40", "a%3Ab%40c.dd", "@", "a@", "9400 ",
		"https://hook.make.com/", "/services/T", "%2Fchat.googleapis.com", ".logic.azure.com?sig=", "-----BEGIN PRIVATE" + " KEY-----a",
		"sk-", "mts_", "eyJa.", "$2$", "bearer ", "basic ", "4111 ", "1 ", "0-", "secretary", "\u00e9", "\\", "map[Cookie:[",
	} {
		text := strings.Repeat(unit, 50_000/slowdown/len(unit))
		checkTime(t, unit, func() {
			r.text(text, "")
			r.text("a://b:c"+text, "")
			r.query(text)
			r.url(text, "")
			r.ofSource().text(text, "")
			r.deep(fields{text: 1}, "", 0)
		})
	}
	route := "GET " + strings.Repeat("/{slug}", 20_000/slowdown)
	path := strings.Repeat("/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", 20_000/slowdown)
	checkTime(t, "a route", func() { r.url(path, route) })
}

func TestALongNameIsNotReadAgainForEachChild(t *testing.T) {
	var child fields
	text := `{"a": 1, "code": 1, "access": "x", "0": "4111", "b": [41], "token_name": ["a"], "password": "a b c", "pin": {"id": 1}}`
	if err := json.Unmarshal([]byte(text), &child); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"!", ".", "aB", "\u00e9"} {
		name := strings.Repeat(unit, 100_000/slowdown/len(unit))
		list, object := make([]any, 500), fields{}
		for i := range list {
			list[i], object[fmt.Sprintf("k%d", i)] = clone(child), clone(child)
		}
		checkTime(t, unit, func() {
			r := rulesOf(sdkMode)
			listText, objectText := asJSON(fields{name: list}), asJSON(fields{name: object})
			r.body(listText, false)
			r.text(objectText, "")
			r.deep(fields{name: list}, "", 0)
			r.deep(fields{name: object}, "", 0)
		})
	}
	// Each key gets the same new name.
	names := fields{}
	for i := range 10_000 / slowdown {
		names[fmt.Sprintf("a%d@b.test", i)] = 1
	}
	checkTime(t, "names", func() { rulesOf(hidingMode).body(asJSON(names), false) })
}

var hostileTexts = func() []any {
	texts := make([]any, 100)
	for i := range texts {
		texts[i] = strings.Repeat("--password "+long[:32]+" @:", 200)
	}
	return texts
}()

func TestAnEventHasOneLimitForItsTexts(t *testing.T) {
	limitTime(t, time.Hour)
	longText := strings.Repeat("The user opened the cart. ", 200)
	longTexts := make([]any, 100)
	for i := range longTexts {
		longTexts[i] = longText
	}
	scrubbed := func(event fields) fields {
		event = clone(event).(fields)
		New(Options{}).Event(event)
		if out := asJSON(event); strings.Contains(out, long[:32]) {
			t.Errorf("a secret stays: %.300s", out)
		}
		return event
	}
	expect := func(name string, actual any, expected any) {
		t.Helper()
		if asJSON(actual) != asJSON(expected) {
			t.Errorf("%s: expected %s, actual %.300s", name, asJSON(expected), asJSON(actual))
		}
	}
	extra := fields{"a": hostileTexts, "b": fields{"c": hostileTexts}}
	event := scrubbed(fields{
		"message": fields{"formatted": "The payment failed"}, "extra": extra, "tags": fields{"release": "one"},
	})
	expect("message", event["message"], fields{"formatted": "The payment failed"})
	expect("tags", event["tags"], fields{"release": "one"})
	if !strings.Contains(asJSON(event["extra"]), truncated) {
		t.Error("the limit did not stop the rules")
	}

	// Long texts leave some space for the short texts after them.
	event = scrubbed(fields{"extra": fields{"a": longTexts, "b": longTexts, "plan": "pro"}})
	expect("the last text", event["extra"].(fields)["b"].([]any)[99], truncated)
	expect("plan", event["extra"].(fields)["plan"], "pro")

	// A number has no text to read, so it stays after the limit. The rules for its key apply.
	app := fields{"rows": hostileTexts, "own": 1, "rate": 0.5, "pin": 4821, "on": true}
	event = scrubbed(fields{"extra": extra, "contexts": fields{"app": app}})
	app = event["contexts"].(fields)["app"].(fields)
	delete(app, "rows")
	expect("app", app, fields{"own": 1, "rate": 0.5, "pin": filtered, "on": true})

	// The next event has its own limit.
	s := New(Options{})
	s.Event(clone(fields{"extra": extra}).(fields))
	expect("the next event", through(s, "extra", fields{"a": "text"}, nil), fields{"a": "text"})
}

// The server ignores a part of an event that has another type.
func TestAnEventOverTheLimitKeepsItsForm(t *testing.T) {
	t.Run("characters", func(t *testing.T) { limitTime(t, time.Hour); checkForm(t) })
	t.Run("time", func(t *testing.T) { limitTime(t, 0); checkForm(t) })
}

func checkForm(t *testing.T) {
	t.Helper()
	data := fields{"row": fields{"id": "a", "tags": []any{"b"}}, "name": "c", "rows": hostileTexts}
	frame := fields{"file": "a.go", "line": 1, "in_app": true, "vars": data}
	crumb := fields{"timestamp": "2026-12-28T10:00:00Z", "message": "open", "data": data}
	event := clone(fields{
		"message": fields{"formatted": "The payment failed", "params": []any{hostileTexts, fields{"a": "b"}, []any{"c"}}},
		"exceptions": []any{fields{
			"type": "E", "frames": []any{frame, frame, frame}, "mechanism": fields{"type": "a", "data": data},
		}},
		"contexts": fields{"a": data, "b": data, "c": data}, "breadcrumbs": []any{crumb, crumb, crumb},
		"user": fields{"id": "7", "data": data}, "tags": fields{"region": "mx"}, "extra": fields{"a": data, "b": data},
		"request": fields{"headers": fields{"A": "b"}, "body": data, "query": data},
	}).(fields)
	New(Options{}).Event(event)
	if count := strings.Count(asJSON(event), truncated); count < 50 {
		t.Errorf("only %d texts are over the limit", count)
	}
	exception := event["exceptions"].([]any)[0].(fields)
	values := []any{
		event["user"].(fields)["data"], exception["mechanism"].(fields)["data"], event["request"].(fields)["body"],
		event["request"].(fields)["query"],
	}
	for _, value := range event["contexts"].(fields) {
		values = append(values, value)
	}
	// A value of "extra" can have each type, so "[Truncated]" can take its place.
	if extra := event["extra"].(fields); len(extra) != 2 {
		t.Errorf("extra: %.200s", asJSON(extra))
	}
	for i := range 3 {
		values = append(values, exception["frames"].([]any)[i].(fields)["vars"], event["breadcrumbs"].([]any)[i].(fields)["data"])
	}
	for i, value := range values {
		if value, isMap := value.(fields); !isMap || len(value) != len(data) {
			t.Errorf("%d: %.200s", i, asJSON(value))
		}
	}
}

func TestALargeValueDoesNotRemoveTheSmallOnes(t *testing.T) {
	limitTime(t, time.Hour)
	rows := make([]any, 100)
	for i := range rows {
		row := fields{}
		for j := range 20 {
			row[fmt.Sprintf("line%d", j)] = strings.Repeat("item name ", 30)
		}
		rows[i] = row
	}
	check := func(event fields, large func(fields) any, small ...func(fields) any) {
		t.Helper()
		before := clone(event).(fields)
		New(Options{}).Event(event)
		if !strings.Contains(asJSON(large(event)), truncated) {
			t.Error("the limit did not stop the rules")
		}
		for i, get := range small {
			if asJSON(get(event)) != asJSON(get(before)) {
				t.Errorf("%d: expected %s, actual %.300s", i, asJSON(get(before)), asJSON(get(event)))
			}
		}
	}
	get := func(path ...any) func(fields) any { return func(event fields) any { return at(event, path) } }
	crumbs := []any{fields{"message": "open", "data": fields{"page": "/cart"}}}
	order := fields{"id": 42, "state": "paid"}
	check(clone(fields{
		"extra":    fields{"rows": rows, "order_id": 42, "customer": fields{"id": "c-17", "plan": "pro"}},
		"contexts": fields{"order": order}, "breadcrumbs": crumbs,
	}).(fields), get("extra", "rows"), get("extra", "order_id"), get("extra", "customer"), get("contexts"), get("breadcrumbs"))
	// The local variables of a frame do not remove the small values.
	frames := []any{fields{"vars": fields{"rows": rows}}, fields{"vars": fields{"id": "a-1"}}}
	check(clone(fields{
		"exceptions": []any{fields{"frames": frames}}, "extra": order, "breadcrumbs": crumbs,
	}).(fields), get("exceptions", 0, "frames", 0), get("exceptions", 0, "frames", 1), get("extra"), get("breadcrumbs"))
	// The same applies to the fields of one context.
	for _, name := range []string{"contexts", "extra"} {
		app := fields{"rows": rows, "state": "paid", "customer": fields{"id": "c-17"}}
		check(clone(fields{name: fields{"app": app}}).(fields), get(name, "app", "rows"), get(name, "app", "state"),
			get(name, "app", "customer"))
	}
}

func TestTheRequestHasItsOwnLimits(t *testing.T) {
	marks := strings.Repeat("@", 14_000)
	rows := make([]any, 50)
	for i := range rows {
		rows[i] = strings.Repeat("The user opened the cart. ", 30)
	}
	for name, request := range map[string]fields{
		"headers": {}, "body": {"body": strings.Repeat("password=", 7000)}, "query": {"query": strings.Repeat("a=b&", 10_000)},
	} {
		request["url"] = "https://a.test/x"
		request["headers"] = fields{"User-Agent": marks, "Referer": marks, "X-A": marks}
		event := fields{
			"extra": fields{"plan": "pro", "rows": rows}, "contexts": fields{"cart": fields{"items": 3, "note": "gift"}},
			"tags": fields{"region": "mx"}, "request": request,
		}
		before := clone(event).(fields)
		New(Options{}).Event(event)
		for _, part := range []string{"extra", "contexts", "tags"} {
			if asJSON(event[part]) != asJSON(before[part]) {
				t.Errorf("%s: the request changes %s", name, part)
			}
		}
	}

	// The headers do not use the limit of the body, and the body does not use the limit of the headers.
	event := fields{"request": fields{
		"headers": fields{"User-Agent": strings.Repeat("@:", 7000), "Referer": strings.Repeat("@:", 7000)},
		"body":    fields{"plan": "pro"},
	}}
	New(Options{}).Event(event)
	if body := event["request"].(fields)["body"].(fields); body["plan"] != "pro" {
		t.Error(body)
	}
	body := fields{}
	for i := range 100 {
		body[fmt.Sprintf("k%d", i)] = strings.Repeat("@:", 512)
	}
	event = fields{"request": fields{"url": "https://a.test/x", "headers": fields{"Accept": "a/b"}, "body": body}}
	New(Options{}).Event(event)
	request := event["request"].(fields)
	if request["url"] != "https://a.test/x" || request["headers"].(fields)["Accept"] != "a/b" {
		t.Errorf("%v %v", request["url"], request["headers"])
	}
	if !strings.Contains(asJSON(request["body"]), truncated) {
		t.Error("the limit did not stop the rules for the body")
	}

	// The data of the app does not use the limit of the request.
	event = fields{"extra": fields{"a": hostileTexts}, "request": fields{"url": "https://a.test/x?token=" + long}}
	New(Options{}).Event(event)
	if url := event["request"].(fields)["url"]; url != "https://a.test/x?token="+filtered {
		t.Error(url)
	}
}

func TestTheTimeIsASecondLimit(t *testing.T) {
	r := rulesOf(sdkMode)
	r.budget = &budget{limit: eventLimit, deadline: time.Now().Add(-time.Second)}
	texts := make([]any, 100)
	for i := range texts {
		texts[i] = strings.Repeat("The user opened the cart. ", 40)
	}
	r.deep(texts, "", 0)
	if texts[0] == truncated || texts[99] != truncated {
		t.Errorf("%v %v", texts[0], texts[99])
	}
}
