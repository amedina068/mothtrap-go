package mothtrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type address struct {
	City   string
	secret string
}

type customer struct {
	ID       int
	Password string `json:"-"`
	Address  address
	Next     *customer
	Tags     []string
}

type masked string

func (masked) String() string { return "****" }

type hidden struct{ Token string }

func (hidden) LogValue() slog.Value {
	return slog.GroupValue(slog.String("kind", "hidden"), slog.Int("size", 3))
}

type panics struct{ Name string }

func (panics) String() string { panic("the String method has a fault") }

type slow struct{ calls *int }

func (s slow) String() string { *s.calls++; time.Sleep(60 * time.Millisecond); return "slow" }

type embedded struct {
	address
	Plan string
}

func TestSerializeValues(t *testing.T) {
	link, _ := url.Parse("https://example.com/a?b=1")
	number := 7
	var noPointer *customer
	var noMap map[string]any
	cases := map[string]struct{ in, want any }{
		"nil":             {nil, nil},
		"bool":            {true, true},
		"int":             {42, int64(42)},
		"int8":            {int8(-4), int64(-4)},
		"uint64":          {uint64(math.MaxUint64), "18446744073709551615"},
		"float32":         {float32(0.1), 0.1},
		"nan":             {math.NaN(), "NaN"},
		"infinity":        {math.Inf(-1), "-Infinity"},
		"complex":         {complex(1, 2), "(1+2i)"},
		"json number":     {json.Number("12"), int64(12)},
		"json text":       {json.Number("x"), "x"},
		"string type":     {LevelError, "error"},
		"stringer":        {masked("secret"), "****"},
		"log valuer":      {hidden{"abc"}, map[string]any{"kind": "hidden", "size": int64(3)}},
		"error":           {errors.New("no money"), "*errors.errorString: no money"},
		"time":            {time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "2026-01-02T03:04:05Z"},
		"duration":        {1500 * time.Millisecond, "1.5s"},
		"url":             {link, "https://example.com/a?b=1"},
		"pointer":         {&number, int64(7)},
		"nil pointer":     {noPointer, nil},
		"nil map":         {noMap, nil},
		"bytes":           {[]byte("text"), "text"},
		"binary":          {[]byte{0xff, 0xfe, 0x00}, "[3 bytes]"},
		"array":           {[2]int{1, 2}, []any{int64(1), int64(2)}},
		"function":        {func() {}, "[func()]"},
		"channel":         {make(chan int), "[chan int]"},
		"context":         {context.WithValue(context.Background(), masked("k"), "v"), "[*context.valueCtx]"},
		"request":         {&http.Request{Header: http.Header{"Authorization": {"x"}}}, "[*http.Request]"},
		"no fields":       {struct{ a int }{1}, "[struct { a int }]"},
		"empty struct":    {struct{}{}, map[string]any{}},
		"method panics":   {panics{"x"}, "[mothtrap.panics]"},
		"string map":      {map[string]string{"a": "b"}, map[string]any{"a": "b"}},
		"int keys":        {map[int]string{7: "b"}, map[string]any{"7": "b"}},
		"struct keys":     {map[address]int{{City: "x"}: 1}, map[string]any{truncated: truncated}},
		"any list":        {[]any{1, "a", nil}, []any{int64(1), "a", nil}},
		"embedded struct": {embedded{address{City: "Mérida"}, "pro"}, map[string]any{"City": "Mérida", "Plan": "pro"}},
		"struct": {
			customer{ID: 7, Password: "p", Address: address{"Mérida", "s"}},
			map[string]any{"ID": int64(7), "Address": map[string]any{"City": "Mérida"}, "Next": nil, "Tags": nil},
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if got := serialize(test.in, maxDepth, &appCalls{}); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestSerializeLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		var deep any = "leaf"
		for range 20 {
			deep = map[string]any{"next": deep}
		}
		got, depth := serialize(deep, maxDepth, &appCalls{}), 0
		for {
			next, ok := got.(map[string]any)
			if !ok {
				break
			}
			got, depth = next["next"], depth+1
		}
		if depth != maxDepth || got != truncated {
			t.Errorf("got depth %d with %v", depth, got)
		}
	})
	t.Run("keys and items", func(t *testing.T) {
		wide := map[int]int{}
		for index := range 300 {
			wide[index] = index
		}
		got := serialize(wide, maxDepth, &appCalls{}).(map[string]any)
		if len(got) != maxKeys+1 || got["..."] != "[200 more keys]" {
			t.Errorf("got %d keys, and %v", len(got), got["..."])
		}
		list := serialize(make([]int, 300), maxDepth, &appCalls{}).([]any)
		if len(list) != maxKeys+1 || list[maxKeys] != "[200 more items]" {
			t.Errorf("got %d items", len(list))
		}
	})
	t.Run("values", func(t *testing.T) {
		row := make([]int, 99)
		table := make([][]int, 99)
		for index := range table {
			table[index] = row
		}
		encoded, _ := json.Marshal(serialize(table, maxDepth, &appCalls{}))
		if !strings.Contains(string(encoded), truncated) {
			t.Error("a table of 9,801 values has no limit")
		}
	})
	t.Run("text", func(t *testing.T) {
		got := serializeWith(strings.Repeat("ñ", 5000), 1, &appCalls{}, cut).(string)
		if len([]rune(got)) != maxString || !strings.HasSuffix(got, "...") {
			t.Errorf("got %d characters", len([]rune(got)))
		}
		if got := serializeWith("a\xffb", 1, &appCalls{}, cut); got != "a\uFFFDb" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("cycles", func(t *testing.T) {
		loop := &customer{ID: 1}
		loop.Next = loop
		got := serialize(loop, maxDepth, &appCalls{}).(map[string]any)
		if got["Next"] != "[Recursion]" {
			t.Errorf("got %v", got["Next"])
		}
		self := map[string]any{}
		self["self"] = self
		if got := serialize(self, maxDepth, &appCalls{}).(map[string]any); got["self"] != "[Recursion]" {
			t.Errorf("got %v", got["self"])
		}
		// The same value two times is not a cycle.
		one := &address{City: "x"}
		twice := serialize([]*address{one, one}, maxDepth, &appCalls{}).([]any)
		if !reflect.DeepEqual(twice[0], twice[1]) {
			t.Errorf("got %v", twice)
		}
	})
}

func TestTheMethodsOfTheAppShareOneTimeLimit(t *testing.T) {
	calls := 0
	values := make([]slow, 10)
	for index := range values {
		values[index] = slow{&calls}
	}
	started := time.Now()
	got := serialize(values, maxDepth, &appCalls{}).([]any)
	if calls != 2 {
		t.Errorf("the SDK called String() %d times", calls)
	}
	if got[0] != "slow" || got[9] != truncated {
		t.Errorf("got %v and %v", got[0], got[9])
	}
	if spent := time.Since(started); spent > time.Second {
		t.Errorf("the calls took %v", spent)
	}
}

func TestSerializeCopiesTheValue(t *testing.T) {
	inner := []string{"a"}
	value := map[string]any{"list": inner}
	got := serialize(value, maxDepth, &appCalls{}).(map[string]any)
	inner[0], value["new"] = "b", 1
	if fmt.Sprint(got) != "map[list:[a]]" {
		t.Errorf("got %v", got)
	}
}

func TestCutForScrub(t *testing.T) {
	text := strings.Repeat("word ", 1000)
	got := cutForScrub(text, 1024)
	if size := len(got); size > 1024+cutMargin || size < 1024+cutMargin-cutSearch || !strings.HasSuffix(got, " ") {
		t.Errorf("got %d characters and the end %q", size, got[size-5:])
	}
	if got := cutForScrub(strings.Repeat("x", 9000), 1024); len(got) != 1024+cutMargin {
		t.Errorf("got %d characters", len(got))
	}
	if got := cutForScrub(strings.Repeat("ñ", 1500), 1024); len([]rune(got)) != 1500 {
		t.Errorf("got %d characters", len([]rune(got)))
	}
}
