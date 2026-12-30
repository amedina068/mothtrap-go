// Package scrub removes secrets from an event before the event leaves the app.
//
// The rules look for credentials: passwords, tokens, keys, cookies, the logins of a URL, private keys and card
// numbers. A secret becomes "[Filtered]", and the text around it stays. An email address also becomes
// "[Filtered]", but not in the user. The rules are those of the Mothtrap server, and
// testdata/filter-cases.json has the cases that the server and the SDKs share.
//
// The key rules are in keys.go, usual.go and facts.go. The rules for a text are in text.go, fields.go,
// jsontext.go, logins.go, webhooks.go and cards.go, and route.go reads the names of the parts of a path.
// rules.go puts them together for one place of an event, and event.go has the places.
//
// The rules fail closed. If a rule stops with a panic, the full text becomes "[Filtered]". A text that is over
// the limit of work becomes "[Truncated]" (budget.go). No text goes out before the rules read all of it.
package scrub

// Options are the rules of the app.
type Options struct {
	// Fields are more words of a sensitive key. A key that has one of them never keeps its value.
	Fields []string
	// Allow are the names of keys that the default key rules do not filter. The rules for a text still apply to
	// their values.
	Allow []string
}

// A Scrubber applies the rules to events. It does not change after New, so many goroutines can use it.
type Scrubber struct {
	// words are the words of the app, in the form of normalKey.
	words []string
	// allowed are the names of Allow, in the form of exactKey.
	allowed []string
	mode    mode
}

// A mode tells whose rules apply. The tests use the modes of the server to compare the two.
type mode uint8

const (
	// sdkMode has the rules of an SDK. An email address stays only in the places of withEmails.
	sdkMode mode = iota
	// serverMode has the default rules of the server. Each email address stays.
	serverMode
	// hidingMode has the rules of a project with the switch "Hide email addresses".
	hidingMode
)

// New returns a scrubber with the default rules and the rules of the app.
func New(options Options) *Scrubber {
	s := &Scrubber{}
	for _, word := range options.Fields {
		if word = normalKey(word); word != "" {
			s.words = append(s.words, word)
		}
	}
	for _, name := range options.Allow {
		if name = exactKey(name); name != "" {
			s.allowed = append(s.allowed, name)
		}
	}
	return s
}

func (s *Scrubber) forSDK() bool { return s.mode == sdkMode }

// Event changes an event in the wire shape in place: map[string]any, []any, string, bool, nil, int, int64,
// uint64, float64 and json.Number. A value of another type becomes "[Filtered]" in the places that the rules
// read. Event never panics.
//
// The rules read the fields that the protocol names. A field that the protocol does not name, for example
// message.password, stays as it is.
func (s *Scrubber) Event(event map[string]any) {
	defer func() {
		if hasFailed(recover()) {
			keepFacts(event)
		}
	}()
	s.scrub(event)
}

// testHookPanic is not nil only in a test. The rules recover from each panic, so a test needs it to find one.
var testHookPanic func(cause any)

// hasFailed tells if a rule stopped with this panic.
func hasFailed(cause any) bool {
	if cause != nil && testHookPanic != nil {
		testHookPanic(cause)
	}
	return cause != nil
}
