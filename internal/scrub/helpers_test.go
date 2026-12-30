package scrub

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
)

// failures is the number of rules that stopped with a panic. The rules recover from it, so no other test shows it.
var failures atomic.Int64

func TestMain(m *testing.M) {
	testHookPanic = func(cause any) {
		if failures.Add(1) == 1 {
			fmt.Printf("a rule failed: %v\n%s", cause, debug.Stack())
		}
	}
	code := m.Run()
	if count := failures.Load(); count > 0 {
		fmt.Printf("%d rules failed\n", count)
		code = 1
	}
	os.Exit(code)
}

// expectPanics stops the count of the failures until the end of the test.
func expectPanics(t *testing.T) {
	usual := testHookPanic
	testHookPanic = nil
	t.Cleanup(func() { testHookPanic = usual })
}

// The tests join the tokens from two parts, so that a secret scanner does not report them. No text has a real
// secret.

func scrubberOf(mode mode, options Options) *Scrubber {
	s := New(options)
	s.mode = mode
	return s
}

// rulesOf returns the rules for free data, with no limit for the event.
func rulesOf(mode mode) rules {
	s := scrubberOf(mode, Options{})
	return rules{Scrubber: s, hasEmails: mode == serverMode}
}

// message returns the message of an event after the rules.
func message(s *Scrubber, text string) string { return through(s, "message", text, nil).(string) }

// first returns the text of a rule.
func first(rule func(string) (string, bool)) func(string) string {
	return func(text string) string {
		clean, changed := rule(text)
		if !changed && clean != text {
			return "The rule does not tell about the change: " + clean
		}
		return clean
	}
}

// both applies one rule after another.
func both(a, b func(string) (string, bool)) func(string) string {
	return func(text string) string { return first(b)(first(a)(text)) }
}

type pair struct{ text, expected string }

func checkPairs(t *testing.T, rule func(string) string, pairs []pair) {
	t.Helper()
	for _, pair := range pairs {
		if actual := rule(pair.text); actual != pair.expected {
			t.Errorf("%q\n expected %q\n actual   %q", pair.text, pair.expected, actual)
		}
	}
}

// checkStays also applies the rule to its own result.
func checkStays(t *testing.T, rule func(string) string, pairs []pair) {
	t.Helper()
	checkPairs(t, rule, pairs)
	for _, pair := range pairs {
		if again := rule(pair.expected); again != pair.expected {
			t.Errorf("two times: %q\n expected %q\n actual   %q", pair.text, pair.expected, again)
		}
	}
}

func same(texts ...string) []pair {
	pairs := make([]pair, len(texts))
	for i, text := range texts {
		pairs[i] = pair{text, text}
	}
	return pairs
}

func server(text string) string { return message(scrubberOf(serverMode, Options{}), text) }

func sdk(text string) string { return message(New(Options{}), text) }

// long is a text of random letters and digits.
var long = strings.Repeat("a1B2c3D4e5F6g7H8i9J0", 3)

// withFreeStack calls a function that uses a nil pointer. The large variable makes the stack of the goroutine grow.
//
// On some computers with Windows, a nil pointer needs more stack than Go keeps for it, and the process stops:
// https://github.com/golang/go/issues/81238.
//
//go:noinline
func withFreeStack(function func()) byte {
	var space [64 << 10]byte
	space[len(os.Args)] = 1
	function()
	return space[len(os.Args)]
}
