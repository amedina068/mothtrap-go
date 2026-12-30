package scrub

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// An sdkCase is one case of a rule that only the SDKs have. The Rust SDK reads the same file. The long secrets have
// "\u" escapes in the file, so that a scanner of secrets does not report them.
type sdkCase struct {
	Name     string         `json:"name"`
	Event    map[string]any `json:"event"`
	Expected map[string]any `json:"expected"`
}

func TestCasesOfTheSDK(t *testing.T) {
	var cases []sdkCase
	readJSON(t, "sdk-cases.json", &cases)
	if len(cases) < 200 {
		t.Fatalf("the file has %d cases", len(cases))
	}
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			input := asJSON(test.Event)
			s := New(Options{})
			// The second time, the rules read their own result.
			for range 2 {
				s.Event(test.Event)
				if !reflect.DeepEqual(test.Event, test.Expected) {
					t.Fatalf("\n input    %s\n expected %s\n actual   %s", input, asJSON(test.Expected), asJSON(test.Event))
				}
			}
		})
	}
}

// loginTexts have the password word in each form of a login.
var loginTexts = []string{
	"https://" + word + "@github.com/a.git", "https://" + word + "!@github.com/a.git", "git+https://" + word + "@host",
	"https://admin:" + word + "@host/a?b=1#c", "admin:" + word + "@proxy:8080", "admin:" + word + "!x@proxy.example.com:8080",
	"mail:" + word + "@smtp:25", "proxy=admin:" + word + "@db.internal/x", "//admin:" + word + "@proxy",
	"smtp://user@corp.com:" + word + "@mail", "smtp://user@corp.com:a/" + word + "@mail", "user@corp.com:" + word + "@mail.corp.com",
	"admin:" + word + "@db.example.com", "admin:" + word + "@db.example.com.", "admin:" + word + "@10.0.0.1/x",
	"admin:" + word + "@10.0.0.1:5432", "admin:" + word + "@10.0.0.1.nip.io", "admin:" + word + "@[2001:db8::1]:80",
	"admin:" + word + "@::1", "admin:" + word + "@localhost", "admin:a@" + word + "@proxy:8080",
	"admin:" + word + "@a@db.example.com", "https://admin:abc@" + word + "@host", "https://admin:a/" + word + "@host/x",
	"https://admin:a/b@" + word + "@host", `https:\/\/` + word + `@host\/x`, "https%3A%2F%2Fadmin%3A" + word + "%40host",
	"https%253A%252F%252Fadmin%253A" + word + "%2540host", "%FF https%3a%2f%2f" + word + "%40host%",
	"(admin:" + word + "@proxy:80)", "[admin:" + word + "@LOCALHOST]",
	"//:" + word + "@proxy", "\u2028admin:" + word + "@db-1:80\u2028", "é//admin:" + word + "@proxy", "admin:" + word + ":@db.example.com:5432",
}

func TestALoginNeverGoesOut(t *testing.T) {
	for _, text := range loginTexts {
		for _, text := range []string{text, `see "` + text + `" now`, "a@b " + text + " c:d@e"} {
			event := fields{
				"message": fields{"formatted": text, "params": []any{text}}, "transaction": text, "extra": fields{"a": []any{text}},
				"user":       fields{"id": text, "username": text, "name": text, "site": text, "data": fields{"a": text}},
				"exceptions": []any{fields{"message": text, "frames": []any{fields{"context": fields{"line": text, "pre": []any{text}}}}}},
				"request":    fields{"url": text, "query": fields{"a": text}, "body": text, "headers": fields{"X-A": text}},
			}
			New(Options{}).Event(event)
			for name, value := range event {
				if out := asJSON(value); strings.Contains(out, word) {
					t.Errorf("%s: %s", name, out)
				}
			}
		}
	}
}

func TestALoginKeepsItsNameAndItsHost(t *testing.T) {
	checkStays(t, sdk, []pair{
		{"admin:x9@proxy:8080", "admin:[Filtered]@proxy:8080"},
		{"//admin:x9@proxy/a", "//admin:[Filtered]@proxy/a"},
		{"a:x9@[::1]:80, b:x9@c:80", "a:[Filtered]@[::1]:80, b:[Filtered]@c:80"},
		{"//admin:x@proxy", "//[Filtered]@proxy"},
		{"//admin:X-OAuth-Basic@proxy", "//[Filtered]@proxy"},
		{"//admin:a?x9@proxy", "//admin:[Filtered]@proxy"},
		{"//admin:a#b@x9@proxy:80", "//admin:[Filtered]@proxy:80"},
		{"10:30@office:22", "10:[Filtered]@office:22"},
	})
}

func TestATextWithAnAtSignAndNoLoginStays(t *testing.T) {
	checkStays(t, sdk, same(
		"admin:x9@proxy", "admin:@proxy:80", "user:42@node1:", "a:b@v1.0:80", "a:b@10:30", "a:b@10.20.30:40",
		"a:b@proxy:123456", "a:b@proxy:80x", "a:b@localhost.x", "a:b@localhost-1", "a:b@1.2.3.4-x", "a:b@sha256:1", `C:\a@b:80`, "a:/b@c",
		"//a:80/b@c", "//a/b:c@d", "//a:b[@c", "@", ":@", "a:@", "://@", "//:@", "@@:80", "x@:80", "to:b@localhost", "f(a:b,@c)",
	))
}

func TestARandomText(t *testing.T) {
	random := "zq9XkT2m" + "VbR7pLs4Wd8N"
	for _, text := range []string{
		random, "4/0AX4Xf" + "Whzq9XkT2mVbR7", "1//0g" + random, "M.C507_BAY.2.U.-" + random, "0.AXoA" + random + ".AgABAAEAAAD",
		"12|" + random, "123456789:AA" + random, "base64:zq9X/kT2mVb" + "+R7pLs4Wd8Nq1Zx3CzQ7Wm2Tk9Rb4Vx8=",
		"zq9X/kT2mVb" + "+R7pLs4Wd8Nq1Zx3C", "qL9+/x7Zk3P" + "/a8Vd1Tm2Yw==", strings.Repeat("0123456789abcdef", 2),
	} {
		if !isRandom(text) {
			t.Errorf("%q is random", text)
		}
	}
	for _, text := range []string{
		"", "E1234", "23000", "hunter2", "users.email_unique", "products:123:price", "1.14.0-beta.2", "uploads/aB3dE5fG7hJ9kL2mN4.jpg",
		`App\Http\Controllers\OrderV2Controller`, "es_MX", "7c9e6679-7425-40de-944b-e07fc1f90ae7",
		"orders:7c9e6679-7425-40de-944b-e07fc1f90ae7", "2026-12-28T10:00:00Z", "2026-12-28T10:00:00.123456+00:00",
		"invoices/2026/Q4/final.pdf", "cart:42", "user.name", "ArrowDown", random + " x", random[:15], "PBKDF2SHA1PasswordHasher",
		"================", "github.com/gin-gonic/gin@v1.10.0",
	} {
		if isRandom(text) {
			t.Errorf("%q is not random", text)
		}
	}
}

func TestTheRuleForARandomTextObeysTheOptions(t *testing.T) {
	random := "zq9XkT2m" + "VbR7pLs4Wd8N"
	text := `{"key":"` + random + `"}`
	for _, test := range []struct {
		options   Options
		key, text any
	}{
		{Options{}, filtered, `{"key":"[Filtered]"}`},
		{Options{Allow: []string{"key"}}, random, text},
		{Options{Allow: []string{"KEY"}, Fields: []string{"key"}}, filtered, `{"key":"[Filtered]"}`},
	} {
		event := fields{"extra": fields{"key": random, "text": text}}
		New(test.options).Event(event)
		if expected := (fields{"key": test.key, "text": test.text}); !reflect.DeepEqual(event["extra"], expected) {
			t.Errorf("%+v: %s", test.options, asJSON(event["extra"]))
		}
	}
}

func TestARandomTextInATextWithAKey(t *testing.T) {
	random := "zq9XkT2m" + "VbR7pLs4Wd8N"
	var pairs []pair
	for _, text := range []string{
		`{"a":1,"key":"{}","b":2}`, `{"key":{"v":"{}"},"b":2}`, `{"key":["a",{"key":["{}"]}]}`, `{\"key\":\"{}\"}`, `{\"key\":{\"v\":\"{}\"}}`,
		"code={}, now", "key='{}'", "a.b user[key]={}", `x key="{}`, `{"key" : "{}"}`, "?key={}&b=1", "key={}.", "KEY={}",
		`{"key":{"key":"a","b":{"c":"{}"}},"key":"{}"}`,
	} {
		expected := strings.ReplaceAll(text, "{}", filtered)
		for _, object := range []string{`{"v":"[Filtered]"}`, `["a",{"key":["[Filtered]"]}]`, `{"key":"a","b":{"c":"[Filtered]"}}`} {
			expected = strings.ReplaceAll(expected, object, `"[Filtered]"`)
		}
		expected = strings.ReplaceAll(expected, `{\"v\":\"[Filtered]\"}`, `\"[Filtered]\"`)
		pairs = append(pairs, pair{strings.ReplaceAll(text, "{}", random), expected})
	}
	checkStays(t, sdk, pairs)
	checkStays(t, sdk, same(
		"key: "+random, "key = "+random, "sort_key="+random, "keys="+random, `{"key":{"a":"cart:42"},"id":"`+random+`"}`,
		`{"key":"a `+random+` b"}`, `{"key":[],"id":"`+random+`"}`, `key="",id="`+random+`"`, `"key`, `"key":`, `"key":{`, "key=", "=", ":",
	))
}

func TestATextAfterTheNameOfASecretInASourceLine(t *testing.T) {
	line := func(text string) string {
		event := fields{"stacktrace": fields{"frames": []any{fields{"context": fields{"line": text}}}}}
		New(Options{Fields: []string{"iban"}}).Event(event)
		return event["stacktrace"].(fields)["frames"].([]any)[0].(fields)["context"].(fields)["line"].(string)
	}
	checkStays(t, line, []pair{
		{`f("iban", "MX1")`, `f("iban", "[Filtered]")`},
		{`f("iban", "true")`, `f("iban", "[Filtered]")`},
		{`f("db.password", "x", "y")`, `f("db.password", "[Filtered]", "y")`},
		{`f('password' ,	'it\'s x')`, `f('password' ,	'[Filtered]')`},
		{"f(`password`, `a\nb`)", "f(`password`, `[Filtered]`)"},
		{`f("password", br##"a"#b"##, 1)`, `f("password", br##"[Filtered]"##, 1)`},
		{`run("f(\"password\", \"x\")")`, `run("f(\"password\", \"[Filtered]\")")`},
		{`f("password", "The password is not valid")`, `f("password", "[Filtered]")`},
		{`f("a", "password", "x")`, `f("a", "password", "[Filtered]")`},
		{`f("password", "mysecret1")`, `f("password", "[Filtered]")`},
		{`f("password", r"x`, `f("password", r"[Filtered]`},
	})
	checkStays(t, line, same(
		`f("password", x, "y")`, `f("password", nil)`, `f("password")`, `f("password",`, `,`, `",`, `"",`, `"password","`, `f("a b password", "x")`,
		`f("password", rust"x")`, `f(password", "x")`, `f("password", "secret", "token")`, `f("password", "clientSecret")`, `f("author", "x")`,
		`f("password", "") + g("a", "b")`, `f("session_driver", "redis")`, `f("password", "Bearer ")`, `f("key", "a", "code", "b")`,
	))
}

func TestABodyThatIsAURL(t *testing.T) {
	for _, text := range []string{"https://a.test/?code=x9", "\n https://a.test/?code=x9\r\n"} {
		if actual := through(New(Options{}), "request.data", text, nil); actual != strings.Replace(text, "x9", filtered, 1) {
			t.Errorf("%q", actual)
		}
	}
	for text, expected := range map[string]bool{
		"https://a": true, " a+b://c ": true, "": false, " ": false, "https://": false, "://a": false, "1a://b": false, "https://a b": false,
		"a:b": false, "https:/a": false,
	} {
		if isURL(text) != expected {
			t.Errorf("%q", text)
		}
	}
}

// The rules for a login have no count of their reads, so this test measures the time.
func TestTheLoginRulesTakeALinearTime(t *testing.T) {
	parts := []string{
		"a", ":", "@", "/", "//", "%", "%25", "%40", "a:", "a@", "a:b@", "a/", "//a:", "#", "://a@", `\`, `/\`, `:\`, "?", "[", "1:", "%2F%2Fa%3A",
		"a:b/@", "a.co@", "]", "a:b@c:80 ", "//a:b@c", "1.", "a://b:@", "::", "a:b@[", "a:b@1.", "\u2028", ":1/", "@a:1/",
	}
	cost := func(text string) time.Duration {
		best := time.Hour
		for range 3 {
			start := processorTime()
			for _, isMarked := range []bool{false, true} {
				filterTokenUsers(text, isMarked, isMarked)
			}
			filterBareLogins(text)
			filterTokensBeforeHosts(text)
			best = min(best, processorTime()-start)
		}
		return best
	}
	for _, part := range parts {
		for _, end := range []string{"", "@", "/@", "@a:1"} {
			small, large := strings.Repeat(part, 4000/len(part))+end, strings.Repeat(part, 32_000/len(part))+end
			// A linear rule takes 8 times as long, and a quadratic rule takes 64 times as long.
			isLinear := false
			for range 5 {
				isLinear = isLinear || cost(large) < 24*cost(small)+2*slowdown*time.Millisecond
			}
			if !isLinear {
				t.Errorf("%q %q", part, end)
			}
		}
	}
}
