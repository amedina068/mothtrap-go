package scrub

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type fields = map[string]any

// checkEvent compares the event after the rules with the expected event. Each is JSON text.
func checkEvent(t *testing.T, s *Scrubber, event, expected string) {
	t.Helper()
	var actual, want map[string]any
	parse := func(text string, value any) {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		if err := decoder.Decode(value); err != nil {
			t.Fatalf("%s: %s", err, text)
		}
	}
	parse(event, &actual)
	parse(expected, &want)
	s.Event(actual)
	if !reflect.DeepEqual(actual, want) {
		t.Errorf("%s\n expected %s\n actual   %s", event, asJSON(want), asJSON(actual))
	}
}

func TestEachPlaceOfAnEventGetsItsRules(t *testing.T) {
	const token = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8"
	checkEvent(t, New(Options{}), `{
		"event_id": "f0e1d2c3-b4a5-4968-8776-655443322110", "platform": "go", "level": "error", "release": "1.0",
		"modules": {"example.com/token": "v1.2.3"},
		"message": {"formatted": "Card 4111 1111 1111 1111 failed", "template": "password=x %s", "params": [{"pin": 4821}, "a"]},
		"transaction": "GET /reset/`+token+`",
		"exceptions": [{
			"type": "*url.Error", "message": "Get \"https://a.test/?token=abc\": EOF",
			"mechanism": {"type": "generic", "handled": false, "data": {"password": "p", "function": "main"}},
			"frames": [{
				"file": "main.go", "line": 7, "function": "main.main", "in_app": true, "vars": {"token": "t", "id": 7},
				"context": {"pre": ["password := \"hunter2\""], "line": "send(token)", "post": ["}"]}
			}]
		}],
		"stacktrace": {"frames": [{"file": "a.go", "vars": {"secret": "s"}, "context": {"line": "pin := \"4821\""}}]},
		"request": {
			"method": "POST", "url": "https://ana:hunter2@a.test/reset/`+token+`?token=abc&page=2#top",
			"query": "code=abc&page=2",
			"headers": {"Authorization": "Bearer x", "X-Csrf-Token": "y", "Accept": "a", "Cookie": "a=b", "X-Empty": "",
				"Referer": "https://a.test/verify/`+token+`/0f9c3b52-7a1e-4d3c-9b8a-1c2d3e4f5a6b"},
			"cookies": {"theme": "dark", "empty": ""}, "env": {"DB_PASS": "x", "PORT": "80"},
			"body": {"user": {"password": "p", "email": "ana@example.com"}, "amount": 12}
		},
		"extra": {"client_secret": "s", "retry": 1, "otp": "123456", "status_code": 500, "user": {"key": "k"},
			"cookie": "session=abc", "Client Secret": "k9"},
		"user": {"id": "4111111111111111", "email": "ana@example.com", "phone": "+4915123456787",
			"data": {"session_id": "1", "plan": "pro"}},
		"tags": {"session": "abc", "region": "mx"},
		"contexts": {"billing": {"stripe_secret": "x", "plan": "pro"}, "client": {"cookie_enabled": true},
			"trace": {"trace_id": "abcdef0123456789abcdef0123456789"}},
		"breadcrumbs": [
			{"type": "http", "category": "fetch", "message": "token=abc",
				"data": {"url": "https://a.test/v1/me?access_token=abc&page=2#top", "status_code": 200}},
			{"type": "http", "data": {"url": "/callback?code=1&client_secret=s", "http.query": "?token=abc&page=2"}},
			{"type": "navigation", "data": {"from": "/a", "to": "/b"}}
		]
	}`, `{
		"event_id": "f0e1d2c3-b4a5-4968-8776-655443322110", "platform": "go", "level": "error", "release": "1.0",
		"modules": {"example.com/token": "v1.2.3"},
		"message": {"formatted": "Card [Filtered] failed", "template": "password=[Filtered] %s",
			"params": [{"pin": "[Filtered]"}, "a"]},
		"transaction": "GET /reset/[Filtered]",
		"exceptions": [{
			"type": "*url.Error", "message": "Get \"https://a.test/?token=[Filtered]\": EOF",
			"mechanism": {"type": "generic", "handled": false, "data": {"password": "[Filtered]", "function": "main"}},
			"frames": [{
				"file": "main.go", "line": 7, "function": "main.main", "in_app": true, "vars": {"token": "[Filtered]", "id": 7},
				"context": {"pre": ["password := \"[Filtered]\""], "line": "send(token)", "post": ["}"]}
			}]
		}],
		"stacktrace": {"frames": [{"file": "a.go", "vars": {"secret": "[Filtered]"},
			"context": {"line": "pin := \"[Filtered]\""}}]},
		"request": {
			"method": "POST", "url": "https://ana:[Filtered]@a.test/reset/[Filtered]?token=[Filtered]&page=2#top",
			"query": "code=[Filtered]&page=2",
			"headers": {"Authorization": "[Filtered]", "X-Csrf-Token": "[Filtered]", "Accept": "a", "Cookie": "[Filtered]",
				"X-Empty": "", "Referer": "https://a.test/verify/[Filtered]/0f9c3b52-7a1e-4d3c-9b8a-1c2d3e4f5a6b"},
			"cookies": {"theme": "[Filtered]", "empty": ""}, "env": {"DB_PASS": "[Filtered]", "PORT": "80"},
			"body": {"user": {"password": "[Filtered]", "email": "ana@example.com"}, "amount": 12}
		},
		"extra": {"client_secret": "[Filtered]", "retry": 1, "otp": "[Filtered]", "status_code": 500, "user": {"key": "k"},
			"cookie": "[Filtered]", "Client Secret": "[Filtered]"},
		"user": {"id": "4111111111111111", "email": "ana@example.com", "phone": "+4915123456787",
			"data": {"session_id": "[Filtered]", "plan": "pro"}},
		"tags": {"session": "[Filtered]", "region": "mx"},
		"contexts": {"billing": {"stripe_secret": "[Filtered]", "plan": "pro"}, "client": {"cookie_enabled": true},
			"trace": {"trace_id": "abcdef0123456789abcdef0123456789"}},
		"breadcrumbs": [
			{"type": "http", "category": "fetch", "message": "token=[Filtered]",
				"data": {"url": "https://a.test/v1/me?access_token=[Filtered]&page=2#top", "status_code": 200}},
			{"type": "http", "data": {"url": "/callback?code=[Filtered]&client_secret=[Filtered]",
				"http.query": "?token=[Filtered]&page=2"}},
			{"type": "navigation", "data": {"from": "/a", "to": "/b"}}
		]
	}`)
}

func TestTheParentTellsThatACodeOrAKeyIsUsual(t *testing.T) {
	checkEvent(t, New(Options{}), `{"extra": {
		"country": {"code": "MX"}, "paymentError": {"code": "card_declined"}, "errors": [{"code": "E1"}, {"code": "E2"}],
		"sort": {"key": "price"}, "coupon": {"code": "SAVE10"}, "redis": {"key": "k"}, "country[code]": "MX",
		"coupon[code]": "SAVE10", "auth": {"guard": "web", "token": "a1"}, "session": {"theme": "dark", "password": "a2"}
	}, "contexts": {"exception": {"code": 1045}, "login": {"code": "123456"}}}`, `{"extra": {
		"country": {"code": "MX"}, "paymentError": {"code": "card_declined"}, "errors": [{"code": "E1"}, {"code": "E2"}],
		"sort": {"key": "price"}, "coupon": {"code": "SAVE10"}, "redis": {"key": "k"}, "country[code]": "MX",
		"coupon[code]": "SAVE10", "auth": {"guard": "web", "token": "[Filtered]"},
		"session": {"theme": "dark", "password": "[Filtered]"}
	}, "contexts": {"exception": {"code": 1045}, "login": {"code": "[Filtered]"}}}`)
}

func TestTheBodyOfARequest(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	for _, test := range []struct{ contentType, body, expected string }{
		{form, "email=ana%40example.com&password=hunter2", "email=[Filtered]&password=[Filtered]"},
		{form, "password", "password"},
		// There is no content type, but the text is pairs.
		{"", "user=ana&api-key=k1&card=4111111111111111", "user=ana&api-key=[Filtered]&card=[Filtered]"},
		{"application/json", `{"user":"ana","password":"p"}`, `{"user":"ana","password":"[Filtered]"}`},
		{form, `{"user":"ana","password":"p"}`, `{"user":"ana","password":"[Filtered]"}`},
		{"", "total = 5 & password later", "total = 5 & password later"},
		{"", `{"4111111111111111":1,"card":4111111111111111,"id":42}`, `{"[Filtered]":1,"card":"[Filtered]","id":42}`},
		// The order of the keys stays, and a number keeps its form.
		{"", `{"b": 1.50, "a": 12345678901234567890, "pin": 1}`, `{"b":1.5,"a":12345678901234567890,"pin":"[Filtered]"}`},
		// The app cut the JSON text.
		{"", `{"a":1,"password":"hunt`, `{"a":1,"password":"[Filtered]"`},
	} {
		request := fields{"body": test.body, "headers": fields{"content-type": test.contentType}}
		New(Options{}).Event(fields{"request": request})
		if request["body"] != test.expected {
			t.Errorf("%s\n expected %s\n actual   %s", test.body, test.expected, request["body"])
		}
	}
	// A framework reads a JSON body with the content type of a form as a key.
	key := `{"password":"hunter2"}`
	body := through(New(Options{}), "request.data", fields{key: ""}, nil)
	if !reflect.DeepEqual(body, fields{`{"password":"[Filtered]"}`: ""}) {
		t.Errorf("%v", body)
	}
}

func TestAnEmailAddressStaysOnlyWhereTheAppOrTheUserGivesIt(t *testing.T) {
	checkEvent(t, New(Options{}), `{
		"message": {"formatted": "to ana@example.com"}, "exceptions": [{"type": "E", "message": "No user ana@example.com"}],
		"user": {"id": "ana@example.com", "email": "ana@example.com", "data": {"contact": "Ana <ana@example.com>"}},
		"extra": {"a": "mail to ana@example.com", "imei": "490154203237518"}, "tags": {"to": "ana@example.com"},
		"contexts": {"mail": {"to": ["ana@example.com"]}},
		"breadcrumbs": [{"message": "to ana@example.com", "data": {"to": "ana@example.com"}}],
		"request": {
			"url": "https://a.test/?to=ana@example.com", "query": {"to": "ana@example.com", "page": "2"},
			"body": {"to": "ana@example.com"},
			"headers": {"X-To": "ana@example.com", "Referer": "https://a.test/?to=ana@example.com"}
		}
	}`, `{
		"message": {"formatted": "to [Filtered]"}, "exceptions": [{"type": "E", "message": "No user [Filtered]"}],
		"user": {"id": "ana@example.com", "email": "ana@example.com", "data": {"contact": "Ana <ana@example.com>"}},
		"extra": {"a": "mail to [Filtered]", "imei": "490154203237518"}, "tags": {"to": "[Filtered]"},
		"contexts": {"mail": {"to": ["[Filtered]"]}},
		"breadcrumbs": [{"message": "to [Filtered]", "data": {"to": "[Filtered]"}}],
		"request": {
			"url": "https://a.test/?to=[Filtered]", "query": {"to": "[Filtered]", "page": "2"},
			"body": {"to": "ana@example.com"},
			"headers": {"X-To": "ana@example.com", "Referer": "https://a.test/?to=[Filtered]"}
		}
	}`)
}

// These rules are only in the SDKs, and not on the server.
func TestTheRulesThatOnlyAnSDKHas(t *testing.T) {
	s := New(Options{})
	checkEvent(t, s, `{
		"contexts": {
			"password": {"value": "a", "ok": true}, "login": {"grant_type": "authorization_code", "code": "a1"}
		},
		"request": {"query": {"q": "Bearer abc.def-123456 x", "ids": ["1", "password=x"], "page": "2"}}
	}`, `{
		"contexts": {
			"password": {"value": "[Filtered]", "ok": true},
			"login": {"grant_type": "authorization_code", "code": "[Filtered]"}
		},
		"request": {"query": {"q": "[Filtered]", "ids": ["1", "[Filtered]"], "page": "2"}}
	}`)
	const token = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0a1B2c3D4e5F6g7H8"
	for _, place := range []string{"request.query", "request.data"} {
		// A query with no "=" is a text.
		if actual := through(s, place, "a=1&"+token+"&b=2", nil); actual != "a=1&[Filtered]&b=2" {
			t.Errorf("%s: %s", place, actual)
		}
		// A token can be the name of a parameter.
		if actual := through(s, place, token+"=1&b=2", nil); actual != "[Filtered]=1&b=2" {
			t.Errorf("%s: %s", place, actual)
		}
	}
}

func TestTheOptionFields(t *testing.T) {
	checkEvent(t, New(Options{Fields: []string{"phone_number", "IBAN", "", " "}}), `{
		"extra": {"Phone-Number": "555-0100", "phone number": true, "iban_code": "DE00", "plan": "pro", "password": "p"},
		"message": {"formatted": "iban=DE00 plan=pro"}, "request": {"query": "IBAN=DE00&plan=pro"},
		"contexts": {"iban": {"a": "x", "b": true}}
	}`, `{
		"extra": {"Phone-Number": "[Filtered]", "phone number": "[Filtered]", "iban_code": "[Filtered]", "plan": "pro",
			"password": "[Filtered]"},
		"message": {"formatted": "iban=[Filtered] plan=pro"}, "request": {"query": "IBAN=[Filtered]&plan=pro"},
		"contexts": {"iban": {"a": "[Filtered]", "b": "[Filtered]"}}
	}`)
}

// The app can have a word for a field of the user.
func TestAWordOfTheAppForTheUser(t *testing.T) {
	s := New(Options{Fields: []string{"ip_address", "email"}})
	checkEvent(t, s, `{"user": {"id": "7", "email": "ana@example.com", "ip_address": "192.0.2.1", "name": "Ana",
		"proxy": "admin:hunter2@db.test", "token": "a", "data": {"email_2": "a", "plan": "pro"}}}`, `{"user": {"id": "7",
		"email": "[Filtered]", "ip_address": "[Filtered]", "name": "Ana", "proxy": "admin:[Filtered]@db.test",
		"token": "[Filtered]", "data": {"email_2": "[Filtered]", "plan": "pro"}}}`)
}

func TestTheOptionAllow(t *testing.T) {
	s := New(Options{Allow: []string{"session-kind", "authProvider", "author_token", "tokens", "authorization", "cookie", ""}})
	checkEvent(t, s, `{
		"extra": {
			"session_kind": "web", "SessionKind": "web", "auth_provider": {"name": "ldap", "password": "p"},
			"session_kind_id": "5", "session": "s", "authorization": "Bearer abc.def-123456",
			"tokens": {"access": "a1b2c3d4e5f6a7b8", "refresh": "daily", "count": 2}
		},
		"tags": {"session_kind": "4111111111111111"},
		"message": {"formatted": "authProvider=ldap auth=x"},
		"request": {"query": "authProvider=ldap&auth=x", "headers": {"Authorization": "x", "Cookie": "a=b"},
			"cookies": {"a": "b"}}
	}`, `{
		"extra": {
			"session_kind": "web", "SessionKind": "web", "auth_provider": {"name": "ldap", "password": "[Filtered]"},
			"session_kind_id": "[Filtered]", "session": "[Filtered]", "authorization": "Bearer [Filtered]",
			"tokens": {"access": "[Filtered]", "refresh": "daily", "count": 2}
		},
		"tags": {"session_kind": "[Filtered]"},
		"message": {"formatted": "authProvider=ldap auth=[Filtered]"},
		"request": {"query": "authProvider=ldap&auth=[Filtered]",
			"headers": {"Authorization": "[Filtered]", "Cookie": "[Filtered]"}, "cookies": {"a": "[Filtered]"}}
	}`)
	// A word of the app wins.
	s = New(Options{Fields: []string{"session"}, Allow: []string{"session_kind", "auth_kind"}})
	checkEvent(t, s, `{"extra": {"session_kind": "web", "auth_kind": "ldap", "": "x"}}`,
		`{"extra": {"session_kind": "[Filtered]", "auth_kind": "ldap", "": "x"}}`)
}

func TestTwoNamesThatBecomeEqualKeepTheirValues(t *testing.T) {
	const names = `{"a@b.test":1,"[Filtered] 2":2,"c@b.test":3,"n":4,"d@b.test":5,"x a@b.test":6}`
	const expected = `{"[Filtered]":1,"[Filtered] 2":2,"[Filtered] 3":3,"n":4,"[Filtered] 4":5,"x [Filtered]":6}`
	s := scrubberOf(hidingMode, Options{})
	// Go has no order for the keys of a map, so the names get their numbers in the order of the alphabet.
	checkEvent(t, s, `{"extra":`+names+`}`,
		`{"extra":{"[Filtered]":1,"[Filtered] 2":2,"[Filtered] 3":3,"n":4,"[Filtered] 4":5,"x [Filtered]":6}}`)
	checkEvent(t, s, `{"extra":`+expected+`}`, `{"extra":`+expected+`}`)
	if actual := through(s, "request.data", names, nil); actual != expected {
		t.Errorf("expected %s, actual %s", expected, actual)
	}
	// A token in the name of a key of a body does not hide another value.
	key := "sk_" + "live_" + strings.Repeat("a1", 12)
	body := `{"` + key + `a":1,"` + key + `b":2}`
	if actual := through(New(Options{}), "request.data", body, nil); actual != `{"[Filtered]":1,"[Filtered] 2":2}` {
		t.Errorf("%s", actual)
	}
}

func TestTheLongestURLWithFragmentsDoesNotFillTheStack(t *testing.T) {
	url := "https://a.test/" + strings.Repeat("#/a", 100_000) + "?token=hunter2"
	if clean, _ := rulesOf(sdkMode).url(url, ""); !strings.HasSuffix(clean, "?token=[Filtered]") {
		t.Error(clean[len(clean)-40:])
	}
}

func TestEachTypeOfAValue(t *testing.T) {
	type custom struct{ Password string }
	secret := "hunter2"
	extra := fields{
		"int": 1, "int64": int64(2), "uint64": uint64(3), "float": 1.5, "json": json.Number("7"), "nil": nil, "true": true,
		"card": "4111111111111111", "pin": 4821, "token": nil, "password": false, "secret": "",
		"struct": custom{secret}, "pointer": &custom{secret}, "bytes": []byte(secret), "error": fmt.Errorf("%s", secret),
		"texts": []string{"password=" + secret}, "map": map[string]string{"password": secret},
	}
	New(Options{}).Event(fields{"extra": extra})
	for name, expected := range (fields{
		"int": 1, "int64": int64(2), "uint64": uint64(3), "float": 1.5, "json": json.Number("7"), "nil": nil, "true": true,
		"card": filtered, "pin": filtered, "token": nil, "password": false, "secret": "",
	}) {
		if !reflect.DeepEqual(extra[name], expected) {
			t.Errorf("%s: expected %v, actual %v", name, expected, extra[name])
		}
	}
	if out := fmt.Sprintf("%v %+v %s", extra, extra["pointer"], extra["bytes"]); strings.Contains(out, secret) {
		t.Error(out)
	}
}

// An app can put a value of another type in each place of an event.
func TestAPlaceWithAValueOfAnotherType(t *testing.T) {
	places := map[string][]string{
		"message": {"formatted", "template", "params"}, "exceptions": {"message", "mechanism", "frames"},
		"stacktrace": {"frames"}, "transaction": nil, "user": {"id", "email", "data"}, "tags": {"a"}, "contexts": {"a"},
		"extra": {"a"}, "breadcrumbs": {"message", "data"},
		"request": {"url", "query", "headers", "cookies", "env", "body"},
	}
	values := []any{
		nil, true, 7, "password=hunter2", fields{"password": "hunter2"}, []any{"password=hunter2", []any{"password=hunter2"}},
		fields(nil), []any(nil), []string{"password=hunter2"}, struct{ A string }{"hunter2"},
		[]map[string]any{{"password": "hunter2"}}, map[string]string{"password": "hunter2"},
	}
	for name, inner := range places {
		for _, value := range values {
			isMap := strings.Contains(fmt.Sprintf("%T", value), "map[")
			var events []fields
			for _, field := range inner {
				if isMap && isOneOf(field, "frames", "mechanism") {
					// The field "password" is not in the protocol.
					continue
				}
				events = append(events, fields{name: []any{fields{field: clone(value)}}})
				if name != "exceptions" && name != "breadcrumbs" {
					events = append(events, fields{name: fields{field: clone(value)}})
				}
			}
			if !isMap {
				events = append(events, fields{name: clone(value)},
					fields{"stacktrace": fields{"frames": []any{fields{"context": clone(value)}}}})
			}
			events = append(events, fields{"stacktrace": fields{"frames": []any{fields{"vars": clone(value)}}}})
			for _, field := range []string{"line", "pre", "post"} {
				frame := fields{"context": fields{field: clone(value)}}
				events = append(events, fields{"exceptions": []any{fields{"frames": []any{frame}}}})
			}
			for _, event := range events {
				New(Options{}).Event(event)
				if out := fmt.Sprint(event); strings.Contains(out, "hunter2") {
					t.Errorf("%s: %s", name, out)
				}
			}
		}
	}
	New(Options{}).Event(nil)
	New(Options{}).Event(fields{})
}

// failWith makes the rule for the known tokens fail for each text with the word.
func failWith(t *testing.T, word string) {
	expectPanics(t)
	usual := knownToken
	knownToken = func() *regexp.Regexp { panic("the rule failed for " + word) }
	t.Cleanup(func() { knownToken = usual })
}

func TestARuleThatFailsFiltersTheTextAndKeepsTheEvent(t *testing.T) {
	failWith(t, "AKIA")
	const secret = "AKIA 1"
	checkEvent(t, New(Options{}), `{
		"level": "error", "message": {"formatted": "`+secret+`", "template": "a", "params": ["`+secret+`", 1]},
		"transaction": "/`+secret+`", "user": {"id": "`+secret+`", "name": "ana"},
		"extra": {"a": "`+secret+`", "b": "ok", "c": {"d": "`+secret+`", "e": 1}}, "tags": {"a": "`+secret+`"},
		"request": {"url": "https://a.test/`+secret+`", "query": "a=`+secret+`", "body": "{\"a\":\"`+secret+`\",\"b\":1}",
			"headers": {"X-A": "`+secret+`", "Accept": "a"}},
		"exceptions": [{"type": "E", "message": "`+secret+`", "frames": [{"line": 1, "context": {"line": "`+secret+`"}}]}]
	}`, `{
		"level": "error", "message": {"formatted": "[Filtered]", "template": "a", "params": ["[Filtered]", 1]},
		"transaction": "[Filtered]", "user": {"id": "[Filtered]", "name": "ana"},
		"extra": {"a": "[Filtered]", "b": "ok", "c": {"d": "[Filtered]", "e": 1}}, "tags": {"a": "[Filtered]"},
		"request": {"url": "[Filtered]", "query": "a=[Filtered]", "body": "{\"a\":\"[Filtered]\",\"b\":1}",
			"headers": {"X-A": "[Filtered]", "Accept": "a"}},
		"exceptions": [{"type": "E", "message": "[Filtered]", "frames": [{"line": 1, "context": {"line": "[Filtered]"}}]}]
	}`)
}

// If the walk over the event fails, only the parts with no free text stay.
func TestAWalkThatFailsKeepsTheFacts(t *testing.T) {
	event := fields{
		"level": "error", "timestamp": "2026-12-28T10:00:00Z", "release": "1.0", "extra": fields{"a": "hunter2"},
		"message": fields{"formatted": "hunter2"}, "logger": "hunter2",
	}
	expectPanics(t)
	// A nil Scrubber has no rules, so the walk stops with a panic.
	var none *Scrubber
	withFreeStack(func() { none.Event(event) })
	expected := fields{
		"level": "error", "timestamp": "2026-12-28T10:00:00Z", "release": "1.0", "message": fields{"formatted": filtered},
	}
	if !reflect.DeepEqual(event, expected) {
		t.Errorf("%v", event)
	}
}

func TestAnObjectInItselfDoesNotStopTheApp(t *testing.T) {
	loop := fields{"password": "hunter2"}
	loop["a"], loop["b"], loop["c"] = loop, loop, []map[string]any{loop}
	list := []any{"password=hunter2", nil, nil}
	list[1], list[2] = list, list
	for _, name := range []string{"extra", "context", "user.data", "frame_vars", "breadcrumb", "request.query", "request.data"} {
		event, _ := place(name, fields{"loop": loop, "list": list}, nil)
		New(Options{}).Event(event)
		if loop["password"] != filtered || list[0] == "password=hunter2" {
			t.Errorf("%s: %v %v", name, loop["password"], list[0])
		}
		if out := asJSON(event); strings.Contains(out, "hunter2") || !strings.Contains(out, truncated) {
			t.Errorf("%s: %.200s", name, out)
		}
	}
	// Each level has the level below it two times.
	shared := fields{"password": "hunter2"}
	for range 60 {
		shared = fields{"a": shared, "b": shared}
	}
	deep := any("password=hunter2")
	for range 100_000 {
		deep = []any{deep}
	}
	event := fields{"extra": fields{"deep": deep, "shared": shared}, "request": fields{"body": fields{"a": deep}}}
	New(Options{}).Event(event)
	if out := asJSON(event); strings.Contains(out, "hunter2") {
		t.Errorf("%.200s", out)
	}
}

func TestDeepJSONTextDoesNotStopTheApp(t *testing.T) {
	for _, text := range []string{
		strings.Repeat("[", 5000) + strings.Repeat("]", 5000),
		strings.Repeat(`{"a":`, 900) + `{"password": "hunter2"}` + strings.Repeat("}", 900),
		strings.Repeat(`{"a":`, 1000), strings.Repeat(`[{"password":`, 300), strings.Repeat(`"`, 4096), strings.Repeat(`\"`, 2048),
	} {
		for _, place := range []string{"extra", "request.query", "request.data", "message"} {
			value := any(text)
			if place == "extra" {
				value = fields{"a": text}
			}
			if out := asJSON(through(New(Options{}), place, value, nil)); strings.Contains(out, "hunter2") {
				t.Errorf("%s: %.200s", place, out)
			}
		}
	}
}

func TestManyGoroutinesUseOneScrubber(t *testing.T) {
	s := New(Options{Fields: []string{"iban"}, Allow: []string{"session_kind"}})
	cases := sharedCases(t)
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			for i := range 200 {
				test := cases[(i*7+worker)%len(cases)]
				event, _ := place(test.Place, clone(test.Input), test.Route)
				s.Event(event)
			}
			if clean := message(s, "iban=DE00 session_kind=web"); clean != "iban=[Filtered] session_kind=web" {
				t.Error(clean)
			}
		})
	}
	group.Wait()
}
