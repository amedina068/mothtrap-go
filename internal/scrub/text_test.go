package scrub

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTheRulesForAText(t *testing.T) {
	checkPairs(t, server, []pair{
		// The login of a URL.
		{"connect to postgres://app:hunter2@db:5432/app failed", "connect to postgres://app:[Filtered]@db:5432/app failed"},
		// No password, no change. The host stays.
		{"see https://example.com:8080/a", "see https://example.com:8080/a"},
		{"rbs_0123456789abcdef0123456789abcde", "rbs_0123456789abcdef0123456789abcde"},
		{"got eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here", "got [Filtered] here"},
		// One part only is not a JWT.
		{"eyJhbGciOiJIUzI1NiJ9 only", "eyJhbGciOiJIUzI1NiJ9 only"},
		{"Authorization: Bearer abc.def-123456", "Authorization: Bearer [Filtered]"},
		{"bearer 0123456789", "bearer [Filtered]"},
		// A word with no digit and no symbol is prose.
		{"Bearer authentication failed", "Bearer authentication failed"},
		// Too short.
		{"Bearer a1", "Bearer a1"},
		{"hash $2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012 ok", "hash [Filtered] ok"},
		{"hash $argon2id$v=19$m=65536,t=4,p=1$c2FsdA$aGFzaA ok", "hash [Filtered] ok"},
		// A price is not a hash.
		{"costs $2 or $10", "costs $2 or $10"},
		{"login password=hunter2 for x", "login password=[Filtered] for x"},
		{`{"password": "a \"b\" c", "user": "ana"}`, `{"password": "[Filtered]", "user": "ana"}`},
		{"token = 'abc' and", "token = '[Filtered]' and"},
		{"'token':'abc'", "'token':'[Filtered]'"},
		// A key that is not sensitive stays.
		{"page=2&sort=name", "page=2&sort=name"},
		// "key: value" with no quotes is prose.
		{"code: 'E1' failed", "code: 'E1' failed"},
		// A key can start with a digit.
		{"9password=x", "9password=[Filtered]"},
		{"a.b-password=x", "a.b-password=[Filtered]"},
		// The filtered value does not match again.
		{"password=[Filtered]", "password=[Filtered]"},
		// `ana:hunter2` in base64.
		{"curl basic YW5hOmh1bnRlcjI= failed", "curl basic [Filtered] failed"},
		{"Basic authentication failed", "Basic authentication failed"},
		{"Basic YW5h is no user", "Basic YW5h is no user"},
		{"GET /u/ana%40example.com 404", "GET /u/ana%40example.com 404"},
		{`dsn postgres:\/\/app:hunter2@db\/app`, `dsn postgres:\/\/app:[Filtered]@db\/app`},
	})
}

func TestAnEmailAddressGoesAway(t *testing.T) {
	checkPairs(t, sdk, []pair{
		{"Duplicate entry 'ana.lopez+x@mail.example.com' for key", "Duplicate entry '[Filtered]' for key"},
		{"GET /u/ana%40example.com 404", "GET /u/[Filtered] 404"},
		{"GET /u/ana%2540example.com 404", "GET /u/[Filtered] 404"},
		{"ana at example dot com", "ana at example dot com"},
		{"@channel hello", "@channel hello"},
	})
}

func TestTheKnownFormsOfAToken(t *testing.T) {
	for _, token := range []string{
		"mts_" + strings.Repeat("0123456789abcdef", 2),
		"mtp_" + strings.Repeat("0123456789abcdef", 2),
		"rbs_" + strings.Repeat("0123456789abcdef", 2),
		"rbp_" + strings.Repeat("0123456789abcdef", 2),
		"AKI" + "AIOSFODNN7EXAMPLE",
		"ASI" + "AIOSFODNN7EXAMPLE",
		"sk_" + "live_" + long[:24],
		"rk_" + "test_" + long[:24],
		"whse" + "c_" + long[:32],
		"gh" + "p_" + long[:36],
		"gh" + "s_" + long[:36],
		"github" + "_pat_" + long[:40],
		"xox" + "b-" + "123456789012-abcdefABCDEF",
		"xap" + "p-" + "1-A012345-678901-abcdef",
		"sk" + "-proj-" + long[:40],
		"sk" + "-ant-" + long[:40],
		"sk" + "-" + long[:48],
		"AIz" + "a" + long[:35],
		"glpat" + "-" + long[:20],
		"base64" + ":" + long[:43] + "=",
		"eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxIn0" + ".c2ln",
	} {
		checkPairs(t, sdk, []pair{
			{"the value " + token + " is bad", "the value [Filtered] is bad"},
			{"(" + token + ")", "([Filtered])"},
			// `\b` knows only the ASCII letters, so no other letter hides a token.
			{"\u00e9" + token, "\u00e9[Filtered]"},
		})
	}
}

func TestAPrivateKeyGoesAway(t *testing.T) {
	const begin, end = "-----BEGIN RSA PRIVATE" + " KEY-----", "-----END RSA PRIVATE" + " KEY-----"
	const body = "MIIEpAIBAAKCAQEA0123456789abcdef\nABCDEF0123456789+/=\n"
	prose := "no line with " + begin + " in the file"
	checkPairs(t, sdk, []pair{
		{"bad key " + begin + "\n" + body + end + " here", "bad key [Filtered] here"},
		// The app cut the text.
		{"bad key " + begin + "\n" + body, "bad key [Filtered]"},
		// The new lines have a backslash.
		{"bad key " + begin + `\n` + strings.ReplaceAll(body, "\n", `\n`), "bad key [Filtered]"},
		// The key has a passphrase.
		{"bad key " + begin + "\nDEK-Info: AES-256-CBC,00\n\nNotARealKeyNotARealKey", "bad key [Filtered]"},
		{prose, prose},
	})

	// A JSON body can have each line in its own string.
	lines := append([]string{begin}, strings.Split(strings.TrimSpace(body), "\n")...)
	text := asJSON(map[string]any{"lines": append(lines, end), "plan": "pro"})
	actual := through(New(Options{}), "request.data", text, nil)
	if expected := `{"lines":["[Filtered]"],"plan":"pro"}`; actual != expected {
		t.Errorf("expected %s, actual %s", expected, actual)
	}
}

// Another text can be between the lines of a key, for example the time of a log.
func TestAPrivateKeyWithOtherTextBetweenItsLines(t *testing.T) {
	lines := []string{
		"-----BEGIN RSA PRIVATE" + " KEY-----", "proc-type: 4,encrypted", "", "MIIEowIBAAKCAQEA" + long[:32], "x" + long[:32],
	}
	join := func(before, after string) string {
		var text strings.Builder
		for _, line := range lines {
			text.WriteString(before + line + after)
		}
		return text.String()
	}
	for _, text := range []string{
		join("2026-12-28 10:00:00 INFO ", "\n"), join("> ", "\n"), join("'", "\\n' +\n"), "[\n" + join("  '", "',\n"),
		join("", "\n"), join("", " "), "-----BEGIN PRIVATE" + " KEY-----\n" + long[:9] + "...",
	} {
		event := map[string]any{
			"message": map[string]any{"formatted": text}, "extra": map[string]any{"a": text},
			"request": map[string]any{"body": text},
		}
		New(Options{}).Event(event)
		if out := asJSON(event); strings.Contains(out, long[:9]) || strings.Contains(out, "MIIE") {
			t.Errorf("%s\n%s", text, out)
		}
	}
	checkPairs(t, sdk, same(
		"The file must start with -----BEGIN PRIVATE"+" KEY-----. Look at /etc/ssl/private/Key01.pem",
		"No -----BEGIN PRIVATE"+" KEY----- line: the file is empty",
		"InvalidArgumentException: -----BEGIN PRIVATE"+" KEY----- in OpenSslKeyReaderException",
	))
}

func TestATextWithNoMatchIsNotCopied(t *testing.T) {
	for _, text := range []string{
		"plain text 42", "time 10:40 ok", "a-b_c <b> 100% $5 --x", `{"id":1,"body":"{\"a\":\"b\"}"}`,
	} {
		if clean, changed := rulesOf(sdkMode).text(text, ""); changed || clean != text {
			t.Errorf("%q changed to %q", text, clean)
		}
	}
	for _, url := range []string{
		"https://shop.example.com/checkout/77?page=2#top", "/orders/0f9c3b52-7a1e-4d3c-9b8a-1c2d3e4f5a6b",
		"https://example.com",
	} {
		if clean, changed := rulesOf(sdkMode).url(url, ""); changed || clean != url {
			t.Errorf("%q changed to %q", url, clean)
		}
	}
}

func TestAPartOfAPathThatIsLikeAToken(t *testing.T) {
	for part, expected := range map[string]bool{
		"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6":    true,
		"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEy_ab": true,
		// A UUID stays, in small letters and in capitals.
		"0f9c3b52-7a1e-4d3c-9b8a-1c2d3e4f5a6b": false,
		"0F9C3B52-7A1E-4D3C-9B8A-1C2D3E4F5A6B": false,
		// The text is too short, or it has no digit, many hyphens or a dot.
		"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d":         false,
		"abcdefghijklmnopqrstuvwxyzabcdefgh":      false,
		"how-to-reset-a-password-in-2026-quickly": false,
		"file.name.with.dots.0123456789abcdef":    false,
	} {
		if isTokenLike(part) != expected {
			t.Errorf("%s: %t", part, !expected)
		}
	}
}

// These are the messages that a person reads each day. Only a value in quotes or after "=" can change.
func TestTheUsualMessagesKeepTheirMeaning(t *testing.T) {
	var messages []string
	readJSON(t, "usual-messages.json", &messages)
	if len(messages) != 146 {
		t.Fatalf("the file has %d messages", len(messages))
	}
	expected := map[string]string{
		`{"password":["The password field is required."]}`:                                             `{"password":"[Filtered]"}`,
		`E11000 duplicate key error collection: app.sessions index: token_1 dup key: { token: "abc" }`: `E11000 duplicate key error collection: app.sessions index: token_1 dup key: { token: "[Filtered]" }`,
		`Key (session_id)=(5) is not present in table "sessions".`:                                     `Key (session_id)=([Filtered]) is not present in table "sessions".`,
		"https://a.test/login?next=/x&code=5":                                                          "https://a.test/login?next=/x&code=[Filtered]",
		"https://a.test/items?key=price&sort=asc":                                                      "https://a.test/items?key=[Filtered]&sort=asc",
		"signature=invalid":           "signature=[Filtered]",
		"Login error: password=empty": "Login error: password=[Filtered]",
	}
	for _, text := range messages {
		clean, changes := expected[text]
		if !changes {
			clean = text
		}
		delete(expected, text)
		checkPairs(t, server, []pair{{text, clean}})
	}
	if len(expected) > 0 {
		t.Errorf("the file does not have %q", expected)
	}
}

// jsonInJSON puts a JSON text in a string of other JSON text, with the escapes of `\u`. Each level adds five
// characters for one quote.
func jsonInJSON(levels int, text string) string {
	for range levels {
		text = strings.NewReplacer(`\`, `\u005c`, `"`, `\u0022`).Replace(text)
		text = `["` + text + `"]`
	}
	return text
}

// The usual form of a JSON string has two times the backslashes at each level. So a text with many levels must
// not use this form.
func TestJSONInJSONDoesNotGrow(t *testing.T) {
	for _, inner := range []string{
		"password=hunter2", `{"password":"hunter2"}`, `["a","password=hunter2"]`, "https://a.test/?token=hunter2",
		`{"a":"b"}`, "no secret",
	} {
		for _, levels := range []int{3, 5, 8, 12, 16, 22} {
			text := jsonInJSON(levels, inner)
			event := map[string]any{
				"message": map[string]any{"formatted": text, "params": []any{text}},
				"extra":   map[string]any{"v": text}, "contexts": map[string]any{"app": map[string]any{"v": text}},
				"user": map[string]any{"data": map[string]any{"v": text}},
				"request": map[string]any{
					"body": map[string]any{"a": text}, "headers": map[string]any{"X-A": text},
					"env": map[string]any{"A": text},
				},
				"breadcrumbs": []any{map[string]any{"message": text, "data": map[string]any{"url": text, "v": text}}},
				"exceptions": []any{map[string]any{
					"message": text, "mechanism": map[string]any{"data": map[string]any{"v": text}},
					"frames": []any{map[string]any{"vars": map[string]any{"v": text}}},
				}},
			}
			size := len(asJSON(event))
			New(Options{}).Event(event)
			out := asJSON(event)
			if strings.Contains(out, "hunter2") {
				t.Errorf("%d levels of %s: the secret stays", levels, inner)
			}
			if len(out) > 8*size+1024 {
				t.Errorf("%d levels of %s: %d bytes from %d", levels, inner, len(out), size)
			}
		}
	}
	// An app that encodes JSON text two times keeps its text.
	twice := asJSON(asJSON(map[string]any{"user": "ana", "token": "abc123"}))
	checkPairs(t, sdk, []pair{{twice, strings.ReplaceAll(twice, "abc123", filtered)}})
}

func TestJSONTextGetsTheRulesOfAnObject(t *testing.T) {
	var object map[string]any
	text := `{"password":"p","errors":{"code":"E1","password":"q"},"coupon":{"code":"SAVE10"},
		"items":[{"token":"t","id":1}],"author":"Ana"}`
	if err := json.Unmarshal([]byte(text), &object); err != nil {
		t.Fatal(err)
	}
	text = asJSON(object)
	two := asJSON(map[string]any{"body": text, "id": 1})
	three := asJSON(map[string]any{"a": asJSON(map[string]any{"b": text})})
	extra := map[string]any{"object": object, "text": text, "two": two, "three": three}
	extra = through(New(Options{}), "extra", extra, nil).(map[string]any)

	expected := asJSON(extra["object"])
	if want := `{"author":"Ana","coupon":{"code":"SAVE10"},"errors":{"code":"E1","password":"[Filtered]"},` +
		`"items":[{"id":1,"token":"[Filtered]"}],"password":"[Filtered]"}`; expected != want {
		t.Errorf("expected %s, actual %s", want, expected)
	}
	parse := func(text any, name string) any {
		var value map[string]any
		if err := json.Unmarshal([]byte(text.(string)), &value); err != nil {
			t.Fatal(err)
		}
		return value[name]
	}
	for name, actual := range map[string]any{
		"text": extra["text"], "two": parse(extra["two"], "body"), "three": parse(parse(extra["three"], "a"), "b"),
	} {
		if actual != expected {
			t.Errorf("%s: expected %s, actual %s", name, expected, actual)
		}
	}
	checkPairs(t, server, []pair{
		// JSON is in the middle of a text, with its quotes escaped.
		{`API said "{\"password\":\"p\",\"a\":1}" now`, `API said "{\"password\":\"[Filtered]\",\"a\":1}" now`},
		// A number of three digits is a status, and not a code of one use.
		{`{"code":404,"message":"no"}`, `{"code":404,"message":"no"}`},
		{`{"code":123456}`, `{"code":123456}`},
		{`{"api":{"key":123456}}`, `{"api":{"key":"[Filtered]"}}`},
	})
}
