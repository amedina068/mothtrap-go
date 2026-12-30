package scrub

import (
	"bufio"
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestSameResultAsTheServer compares the rules with the Rust code of the server on random texts. The variable
// MOTHTRAP_SCRUB_SERVER is the path of a program that reads one JSON object on each line, for example
// {"place": "message", "input": "password=x"}, and prints the value after the rules of the server.
// MOTHTRAP_SCRUB_SEED and MOTHTRAP_SCRUB_COUNT change the texts.
func TestSameResultAsTheServer(t *testing.T) {
	program := os.Getenv("MOTHTRAP_SCRUB_SERVER")
	if program == "" {
		t.Skip("MOTHTRAP_SCRUB_SERVER has no program")
	}
	number := func(name string, usual int) int {
		if value, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return value
		}
		return usual
	}
	g := newGenerator(t, uint64(number("MOTHTRAP_SCRUB_SEED", 1)))
	texts := make([]serverText, number("MOTHTRAP_SCRUB_COUNT", 5000))
	for i := range texts {
		texts[i] = g.text()
	}
	different := compare(t, program, texts)
	borders := len(different)
	for i, text := range different {
		text.Input = withBorders(text.Input)
		different[i] = text
	}
	// In Rust, `\b` knows each letter of Unicode. In Go it knows only the ASCII letters, so a token after another
	// letter also goes away. With a space between the two, no difference can stay.
	different = compare(t, program, different)
	borders -= len(different)
	for i, text := range different {
		if i < 40 {
			server, own := asJSON(text.server), asJSON(text.scrub())
			start := 0
			for start < min(len(server), len(own)) && server[start] == own[start] {
				start++
			}
			start = max(0, start-80)
			t.Errorf("%s\n input  %s\n server %d: %.300s\n go     %d: %.300s", text.Place, asJSON(text.Input), start,
				server[start:], start, own[start:])
		}
	}
	t.Logf("%d texts, %d with another border of a word, %d other differences", len(texts), borders, len(different))
}

// compare returns the texts with another result on the server.
func compare(t *testing.T, program string, texts []serverText) (different []serverText) {
	var input bytes.Buffer
	encoder := json.NewEncoder(&input)
	encoder.SetEscapeHTML(false)
	for _, text := range texts {
		if err := encoder.Encode(text); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(program)
	command.Stdin, command.Stderr = &input, os.Stderr
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(bytes.NewReader(output))
	lines.Buffer(nil, 1<<26)
	for _, text := range texts {
		if !lines.Scan() {
			t.Fatal("the server has fewer results")
		}
		decoder := json.NewDecoder(bytes.NewReader(lines.Bytes()))
		decoder.UseNumber()
		if err := decoder.Decode(&text.server); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(text.scrub(), text.server) {
			different = append(different, text)
		}
	}
	return different
}

var joined = regexp.MustCompile(`([^\x00-\x7f])([A-Za-z0-9_])|([A-Za-z0-9_])([^\x00-\x7f])`)

// withBorders puts a space between an ASCII letter and another letter.
func withBorders(value any) any {
	switch value := value.(type) {
	case string:
		for range 2 {
			value = joined.ReplaceAllString(value, "$1$3 $2$4")
		}
		return value
	case []any:
		for i, item := range value {
			value[i] = withBorders(item)
		}
	case map[string]any:
		for key, item := range value {
			value[key] = withBorders(item)
		}
	}
	return value
}

type serverText struct {
	Place string  `json:"place"`
	Input any     `json:"input"`
	Route *string `json:"route,omitempty"`
	Hide  bool    `json:"hide"`
	// server is the result of the server.
	server any
}

func (s serverText) scrub() any {
	scrubber := New(Options{})
	scrubber.mode = serverMode
	if s.Hide {
		scrubber.mode = hidingMode
	}
	if s.Place == "request.form" {
		headers := map[string]any{"content-type": "application/x-www-form-urlencoded"}
		request := map[string]any{"body": s.Input, "headers": headers}
		scrubber.Event(map[string]any{"request": request})
		return cutBody(request["body"])
	}
	if s.Place == "request.data" {
		return cutBody(through(scrubber, s.Place, s.Input, nil))
	}
	if s.Route != nil {
		// place adds the method.
		request := map[string]any{"url": s.Input}
		scrubber.Event(map[string]any{"request": request, "transaction": *s.Route})
		return request["url"]
	}
	return through(scrubber, s.Place, s.Input, nil)
}

// cutBody cuts a body as the server does it after the rules.
func cutBody(body any) any {
	const limit = 1024
	if text := []rune(body.(string)); len(text) > limit {
		return string(text[:limit-3]) + "..."
	}
	return body
}

// A generator makes texts from the shared cases and from the pieces that the rules look for.
type generator struct {
	*rand.Rand
	seeds, keys []string
}

var pieces = []string{
	"password=", "password: ", "passwd: ", "token=", "token: ", "secret", "api_key=", "code=", "key=", "&", "=", ":", "@",
	"?", "#", "/", "//", "://", "https://", "ana:hunter2@db.example.com", "ana@example.com", "@db.test:5432", "@localhost",
	`"`, `'`, "`", `\"`, `\\`, `\`, "{", "}", "[", "]", "(", ")", ",", ";", " ", "\n", "\t", ".", "-", "--", "--password ",
	"'--token=", "<", ">", "</password>", "<password>", "%40", "%3A", "%2F", "%253A", "%2540", "+", "%", `"password":`,
	`"code":`, `"state":"x"`, `{"a":"`, `"session":{`, "null", "true", "123", "4111 1111 1111 1111", "4111111111111111",
	"378282246310005", "55", "Bearer ", "bearer abc.def-123456", "Basic dXNlcjpwYXNz", "Authorization: ", "Cookie: a=b; c=d",
	"X-Api-Key: ", "Digest a=", "eyJhbGciOi.eyJzdWIiOi.sig-1", "AKIA" + "IOSFODNN7EXAMPLE", "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
	"sk_live_" + "a1B2c3D4e5F6", "$2y$10$" + "abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
	"-----BEGIN RSA PRIVATE KEY-----\n", "MIIEowIBAAKCAQEA1234", "-----END RSA PRIVATE KEY-----", "hooks.slack.com/services/",
	"T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX", "https://discord.com/api/webhooks/1/a", ".logic.azure.com/x?sig=abc",
	"grant_type=authorization_code", "redirect_uri=", "[Filtered]", "\u00e9", "\u4e2d", "\u017f", "\u212a", "\u0130", "\u00a0",
	"\U0001F600", ":=", "=>", "==", "::", "hunter2", "s3cretPass", "missing", "required", "a", "Ab1", "x-api-key", "user[token]=",
	"user%5Btoken%5D=", "Key (user_id, token)=(5, abc)", "access key: ", "unexpected token: ", "mailto:", "10:30", "...",
	"0f8fad5b-d9cb-469f-a165-70867728950e", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
}

func newGenerator(t testing.TB, seed uint64) *generator {
	g := &generator{Rand: rand.New(rand.NewPCG(seed, 7))}
	var add func(value any)
	add = func(value any) {
		switch value := value.(type) {
		case string:
			g.seeds = append(g.seeds, value)
		case []any:
			for _, item := range value {
				add(item)
			}
		case map[string]any:
			for _, key := range goMap(value).keys() {
				g.keys = append(g.keys, key)
				add(value[key])
			}
		}
	}
	for _, test := range sharedCases(t) {
		add(test.Input)
	}
	return g
}

func pick[T any](g *generator, from []T) T { return from[g.IntN(len(from))] }

func (g *generator) piece() string {
	if g.IntN(4) == 0 {
		return pick(g, g.keys)
	}
	return pick(g, pieces)
}

// plain returns a text: a seed with changes, or some pieces.
func (g *generator) plain() string {
	var text string
	if g.IntN(3) > 0 {
		text = pick(g, g.seeds)
		if g.IntN(4) == 0 {
			text += pick(g, []string{"", " ", "&", ",", "\n"}) + pick(g, g.seeds)
		}
	} else {
		for range 1 + g.IntN(8) {
			text += g.piece()
		}
	}
	for range g.IntN(5) {
		text = g.mutate(text)
	}
	if len(text) > 3000 {
		text = text[:3000]
	}
	return strings.ToValidUTF8(text, "")
}

func (g *generator) border(text string) int {
	at := g.IntN(len(text) + 1)
	for at < len(text) && !utf8.RuneStart(text[at]) {
		at++
	}
	return at
}

func (g *generator) mutate(text string) string {
	a, b := g.border(text), g.border(text)
	if a > b {
		a, b = b, a
	}
	switch g.IntN(7) {
	case 0:
		return text[:a]
	case 1:
		return text[:a] + text[min(b, a+3):]
	case 2:
		return text[:b] + text[a:b] + text[b:]
	case 3:
		return text[:a] + pick(g, pieces) + text[min(b, a+4):]
	case 4:
		if a < len(text) {
			return text[:a] + strings.ToUpper(text[a:b]) + text[b:]
		}
	case 5:
		quoted := string(appendString(nil, text))
		return pick(g, []string{quoted, quoted[1 : len(quoted)-1], `{"a":` + quoted + "}"})
	}
	return text[:a] + pick(g, pieces) + text[a:]
}

func (g *generator) fields(depth int) map[string]any {
	fields := map[string]any{}
	for range 1 + g.IntN(3) {
		key := pick(g, g.keys)
		if g.IntN(5) == 0 {
			key = g.mutate(key)
		}
		fields[strings.ToValidUTF8(key, "")] = g.value(depth)
	}
	return fields
}

func (g *generator) value(depth int) any {
	switch n := g.IntN(12); {
	case n == 0:
		return nil
	case n == 1:
		return true
	case n == 2:
		return json.Number(pick(g, []string{"0", "12", "4821", "4111111111111111", "1.5", "-3", "123456"}))
	case n == 3 && depth < 3:
		return []any{g.value(depth + 1), g.value(depth + 1)}
	case n <= 5 && depth < 3:
		return g.fields(depth + 1)
	}
	return g.plain()
}

func (g *generator) text() serverText {
	text := serverText{Hide: g.IntN(4) == 0}
	text.Place = pick(g, []string{
		"message", "message", "message", "extra", "extra", "context", "request.query", "request.data", "request.data", "request.form",
		"request.headers", "url", "url", "user.data",
	})
	switch text.Place {
	case "extra", "context", "user.data":
		fields := g.fields(0)
		if text.Place == "context" {
			// Only an SDK looks for the names of OAuth in the first level of a context.
			for _, name := range oauthNames {
				delete(fields, name)
			}
		}
		text.Input = fields
	case "request.headers":
		text.Input = map[string]any{pick(g, []string{"Referer", "Origin", "X-Custom", pick(g, g.keys)}): g.plain()}
	case "request.data":
		text.Input = g.plain()
		if g.IntN(2) == 0 {
			text.Input = asJSON(g.fields(0))
		}
	case "url":
		url := g.plain()
		if g.IntN(2) == 0 {
			url = "https://a.test/" + g.piece() + "/" + url
		}
		text.Input = url
		route := pick(g, []string{"GET /reset/{token}", "/{a}/{key}", "", "POST /a/:code/x", "GET /{path...}", "/<int:id>/<token>"})
		text.Route = &route
	default:
		text.Input = g.plain()
	}
	return text
}
