package scrub

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// A sharedCase is one case that the server and the SDKs share. route is the template of the route, and
// hide_emails is a switch of a project on the server.
type sharedCase struct {
	Name       string  `json:"name"`
	Place      string  `json:"place"`
	Input      any     `json:"input"`
	Expected   any     `json:"expected"`
	HideEmails bool    `json:"hide_emails"`
	Route      *string `json:"route"`
}

func readJSON(t testing.TB, name string, out any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		t.Fatal(err)
	}
}

// place returns an event in the wire shape with the value in it, and the path of the value.
func place(name string, value any, route *string) (event map[string]any, path []any) {
	object := func(name string, value any) map[string]any { return map[string]any{name: value} }
	crumb := map[string]any{"timestamp": "2026-12-24T10:39:59.000000Z", "level": "info", "type": "http"}
	switch name {
	case "context":
		return object("contexts", object("app", value)), []any{"contexts", "app"}
	case "breadcrumb":
		crumb["data"] = value
		return object("breadcrumbs", []any{crumb}), []any{"breadcrumbs", 0, "data"}
	case "breadcrumb.category":
		crumb["category"] = value
		return object("breadcrumbs", []any{crumb}), []any{"breadcrumbs", 0, "category"}
	case "frame_vars":
		frame := map[string]any{"file": "a.go", "line": 1, "in_app": true, "vars": value}
		exception := map[string]any{"type": "E", "frames": []any{frame}}
		return object("exceptions", []any{exception}), []any{"exceptions", 0, "frames", 0, "vars"}
	case "exception.type":
		return object("exceptions", []any{object("type", value)}), []any{"exceptions", 0, "type"}
	case "request.query", "request.headers":
		field := strings.TrimPrefix(name, "request.")
		return object("request", object(field, value)), []any{"request", field}
	case "request.data":
		return object("request", object("body", value)), []any{"request", "body"}
	case "url":
		event := object("request", object("url", value))
		if route != nil {
			event["transaction"] = "GET " + *route
		}
		return event, []any{"request", "url"}
	case "message":
		return object("message", object("formatted", value)), []any{"message", "formatted"}
	case "user.data":
		return object("user", map[string]any{"id": "1", "data": value}), []any{"user", "data"}
	case "extra", "tags", "transaction", "logger", "server_name":
		return object(name, value), []any{name}
	}
	panic("no place " + name)
}

func at(value any, path []any) any {
	for _, key := range path {
		switch key := key.(type) {
		case int:
			value = value.([]any)[key]
		case string:
			value = value.(map[string]any)[key]
		}
	}
	return value
}

// through scrubs an event with the value in the place, and returns the new value.
func through(s *Scrubber, name string, value any, route *string) any {
	event, path := place(name, clone(value), route)
	s.Event(event)
	return at(event, path)
}

// namePlaces are the names that the app gives. The SDK lets an email address stay in them. The server has the
// switch hide_emails for them, so the test applies the rule itself.
var namePlaces = []string{"logger", "server_name", "exception.type", "breadcrumb.category"}

func isNamePlace(name string) bool { return isOneOf(name, namePlaces...) }

func sharedCases(t testing.TB) []sharedCase {
	var cases []sharedCase
	readJSON(t, "filter-cases.json", &cases)
	return cases
}

func TestSharedCases(t *testing.T) {
	cases := sharedCases(t)
	if len(cases) != 404 {
		t.Fatalf("the file has %d cases", len(cases))
	}
	for i, test := range cases {
		t.Run(fmt.Sprintf("%d %s", i, test.Place), func(t *testing.T) {
			s := New(Options{})
			s.mode = serverMode
			if test.HideEmails {
				s.mode = hidingMode
			}
			actual := through(s, test.Place, test.Input, test.Route)
			if text, isText := actual.(string); isText && test.HideEmails && isNamePlace(test.Place) {
				actual, _ = filterEmails(text)
			}
			if !reflect.DeepEqual(actual, test.Expected) {
				t.Errorf("%s\n input    %s\n expected %s\n actual   %s", test.Name, asJSON(test.Input),
					asJSON(test.Expected), asJSON(actual))
			}
		})
	}
}

func asJSON(value any) string {
	text, err := json.Marshal(value)
	if err != nil {
		return err.Error()
	}
	return string(text)
}

var address = regexp.MustCompile(`(?i)[\w.%+\-]+(?:@|%40)[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}`)

// ofTheSDK returns the result of the server after the one rule that only the SDK has: an email address goes
// away, but not in the user, in a name, in a header and in the fields of a body.
func ofTheSDK(value any, place string, isText bool) any {
	switch value := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range value {
			out[key] = ofTheSDK(item, place, isText)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = ofTheSDK(item, place, isText)
		}
		return out
	case string:
		if place == "user.data" || isNamePlace(place) || place == "request.headers" || (place == "request.data" && !isText) {
			return value
		}
		return address.ReplaceAllString(value, filtered)
	}
	return value
}

func TestSharedCasesWithTheRulesOfTheSDK(t *testing.T) {
	count := 0
	for i, test := range sharedCases(t) {
		if test.HideEmails {
			continue
		}
		count++
		t.Run(fmt.Sprintf("%d %s", i, test.Place), func(t *testing.T) {
			_, isText := test.Input.(string)
			expected := ofTheSDK(test.Expected, test.Place, isText)
			actual := through(New(Options{}), test.Place, test.Input, test.Route)
			if !reflect.DeepEqual(actual, expected) {
				t.Errorf("%s\n input    %s\n expected %s\n actual   %s", test.Name, asJSON(test.Input),
					asJSON(expected), asJSON(actual))
			}
		})
	}
	if count != 383 {
		t.Errorf("the test has %d cases", count)
	}
}
