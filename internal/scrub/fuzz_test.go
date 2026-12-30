package scrub

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// plantedSecrets have a known form. The rules find them in each text.
var plantedSecrets = []string{
	"gh" + "p_" + long[:36],
	"AKI" + "AIOSFODNN7EXAMPLE",
	"sk_" + "live_" + long[:24],
	"mts_" + strings.Repeat("0123456789abcdef", 2),
	"eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxIn0" + ".c2lnbmF0dXJl",
	"4111 1111 1111 1111",
	"glpat" + "-" + long[:20],
	"-----BEGIN PRIVATE" + " KEY-----\nMIIEvQIBADANBgkqhkiG9w0B" + long[:32] + "\n-----END PRIVATE" + " KEY-----",
}

// word is a secret with no known form. Only its key tells that it is a secret.
const word = "Zq7Rk2Lm9Xp4"

// randomText is a secret under a usual name such as "key".
const randomText = "zq9XkT2m" + "VbR7pLs4Wd8N"

// fuzzedParts are the parts of an event for one run of FuzzEvent. An event with all the parts makes the run slow.
var fuzzedParts = [][]string{
	{"message", "transaction", "tags"}, {"exceptions", "stacktrace"}, {"extra", "contexts"}, {"breadcrumbs", "user"},
	{"request"},
}

// FuzzEvent puts a secret next to a text in each place of an event. The object with the name before gets a secret
// of one word: in an object such as "errors", a sentence under "api_key" is a message of a validation and stays.
func FuzzEvent(f *testing.F) {
	for i, test := range sharedCases(f) {
		if i%4 != 0 {
			continue
		}
		text, isText := test.Input.(string)
		if !isText {
			text = asJSON(test.Input)
		}
		f.Add(text, "", uint8(i))
		f.Add(text[:len(text)/2], text[len(text)/2:], uint8(i*7))
	}
	for i, text := range hostileParts {
		f.Add(strings.Repeat(text, 50), text, uint8(i*9))
	}
	f.Fuzz(func(t *testing.T, before, after string, number uint8) {
		if len(before)+len(after) > 1024 {
			return
		}
		failed := failures.Load()
		parts := fuzzedParts[int(number)/len(plantedSecrets)%len(fuzzedParts)]
		secret := plantedSecrets[int(number)%len(plantedSecrets)]
		text := before + " " + secret + " " + after
		// These secrets have only the rules of the SDKs.
		login := before + " admin:" + word + "@proxy:8080 " + after
		// A quote in the text before can hide the name, so this line starts with the name.
		argument := `log("api_token", "` + word + `") ` + after
		event := fields{
			"message":     fields{"formatted": text, "template": text, "params": []any{text, fields{"a": text}}},
			"transaction": text,
			"exceptions": []any{fields{
				"type": "E", "message": text, "mechanism": fields{"data": fields{"a": text}},
				"frames": []any{fields{
					"vars": fields{"a": text, "password": word + after}, "context": fields{"line": text, "pre": []any{text, argument}, "post": []any{login}},
				}},
			}},
			"stacktrace": fields{"frames": []any{fields{"vars": fields{"a": []any{text}}}}},
			"extra": fields{
				"a": text, "token": word + after, before: fields{"api_key": word}, "json": asJSON(fields{"a": text}),
				"fields": asJSON(fields{"a": before, "password": word + after}), "login": login, "key": fields{"v": randomText, "a": after},
				"random": asJSON(fields{"a": before, "key": randomText}),
			},
			"tags":     fields{"a": text, "session_token": word + after},
			"contexts": fields{"app": fields{"a": text, "client_secret": word + after}, "password": fields{"a": word + after}},
			"breadcrumbs": []any{fields{
				"message": text, "data": fields{"url": "https://a.test/" + text, "a": text, "http.query": "?a=" + text},
			}},
			"request": fields{
				"url":     "https://a.test/?a=" + url.QueryEscape(before) + "&token=" + url.QueryEscape(word+after) + "&b=" + text,
				"query":   "a=" + url.QueryEscape(before) + "&password=" + url.QueryEscape(word+after) + "&b=" + text,
				"headers": fields{"Authorization": word + after, "Cookie": word + after, "X-Api-Key": word + after, "X-A": text},
				"cookies": fields{"a": word + after}, "env": fields{"DB_PASSWORD": word + after, "A": text},
				"body": asJSON(fields{"a": before, "password": word + after, "text": text}),
			},
			"user": fields{"username": before, "name": login, "data": fields{"password": word + after}, "key": randomText},
		}
		if !strings.HasPrefix(secret, "4111") {
			// The digits of an id are never a card number.
			event["user"].(fields)["id"] = text
		}
		for name := range event {
			if !slices.Contains(parts, name) {
				delete(event, name)
			}
		}
		New(Options{}).Event(event)
		if count := failures.Load(); count != failed {
			t.Fatalf("a rule failed for %q and %q", before, after)
		}
		isIn := func(text string) bool {
			return strings.Contains(text, word) || strings.Contains(text, randomText) || strings.Contains(text, asJSON(secret)[1:len(asJSON(secret))-1])
		}
		if isIn(asJSON(before + after)) {
			return
		}
		for name, value := range event {
			if out := asJSON(value); isIn(out) {
				t.Errorf("%s: a secret stays for %q and %q\n%s", name, before, after, out)
			}
		}
	})
}

// FuzzText shows that no text stops a rule or makes another text that is not correct.
func FuzzText(f *testing.F) {
	g := newGenerator(f, 5)
	for range 100 {
		f.Add(g.plain(), "password")
	}
	f.Fuzz(func(t *testing.T, text, key string) {
		if len(text)+len(key) > 4096 {
			return
		}
		failed := failures.Load()
		event := fields{
			"message": fields{"formatted": text}, "extra": fields{key: text}, "contexts": fields{key: fields{key: text}},
			"stacktrace": fields{"frames": []any{fields{"context": fields{"line": text}, "vars": fields{key: []any{text}}}}},
			"request":    fields{"url": text, "query": text, "body": text, "headers": fields{key: text}},
		}
		New(Options{Fields: []string{"iban"}}).Event(event)
		if count := failures.Load(); count != failed {
			t.Fatalf("a rule failed for %q and %q", text, key)
		}
		clean, _ := event["message"].(fields)["formatted"].(string)
		if len(clean) > 8*len(text)+100 {
			t.Errorf("%d bytes from %d", len(clean), len(text))
		}
		hasLetters := func(text string) bool { return strings.ContainsFunc(text, unicode.IsLetter) }
		if hasLetters(clean) && !hasLetters(text) && !strings.Contains(clean, filtered) && clean != truncated {
			t.Errorf("%q from %q", clean, text)
		}
	})
}
