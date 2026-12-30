package scrub

import (
	"time"
	"unicode/utf8"
)

// The rules run in the goroutine of the app, so the work for one event has a limit. The limit of work is for
// one text, and an event can have thousands of texts. After the limit of the event, a text becomes
// "[Truncated]". So no text goes out before the rules read it.
//
// The limit counts characters, so an event gives the same result on a fast and on a slow computer. The limit
// of time comes second.

// truncated is the text that takes the place of a text that the rules did not read.
const truncated = "[Truncated]"

const (
	// eventLimit is the number of characters for the data that the app gives.
	eventLimit = 200_000
	// A client writes the data of the request. So this data has its own limits, and it cannot use the limit
	// of the app.
	requestLimit = 30_000
	bodyLimit    = 50_000
	// eachCost is the fixed cost of a text and of a key.
	eachCost = 32
	// A text of this cost or less has 1/8 more space. So a few long texts do not remove all the data after
	// them.
	shortCost  = 512
	shortShare = 8
	// clockStep is the cost between two looks at the clock.
	clockStep = 4096
)

// maxTime is the limit for all the parts of one event. Only a test changes it.
var maxTime = 500 * time.Millisecond

// budget is the number of characters that the rules can read for one part of an event. A nil budget has no
// limit. Only one goroutine uses it.
type budget struct {
	limit, used, unchecked int
	deadline               time.Time
	isLate                 bool
	// isReading: the rules read a text now. They also call themselves for the parts of the text.
	isReading bool
}

// isOver takes the characters of a key and tells if the limit is over.
func (b *budget) isOver(size int) bool {
	if b == nil || b.isReading {
		return false
	}
	b.used += size + eachCost
	return !b.hasSpace(0)
}

// start takes the characters of a text. It tells if the rules can read the text.
func (b *budget) start(text string) bool {
	// Many texts can come after the limit, so the first look does not read the text.
	if !b.hasSpace(utf8.RuneCountInString(text) + eachCost) {
		return false
	}
	size := cost(text) + eachCost
	if !b.hasSpace(size) {
		return false
	}
	b.used += size
	b.unchecked += size
	b.isReading = true
	return true
}

func (b *budget) stop() {
	b.isReading = false
	if b.unchecked >= clockStep {
		b.unchecked = 0
		b.isLate = b.isLate || time.Now().After(b.deadline)
	}
}

func (b *budget) hasSpace(size int) bool {
	limit := b.limit
	if size <= shortCost {
		limit += limit / shortShare
	}
	return !b.isLate && b.used+size <= limit
}

const (
	digitsCost  = 16
	nameCost    = 32
	webhookCost = 128
)

// charCosts has the cost of each byte. The rules start a search at each mark, so a mark costs more. A byte in
// a character costs nothing, because the limit counts characters.
var charCosts = func() *[256]uint8 {
	costs := new([256]uint8)
	for char := range costs {
		if utf8.RuneStart(byte(char)) {
			costs[char] = 1
		}
	}
	for char, extra := range map[byte]uint8{
		'@': 7, ':': 15, '=': 15, '%': 15, '\\': 23, '"': 6, '\'': 6, '.': 3, '[': 12, ']': 12, '{': 12, '}': 12,
		'<': 12,
	} {
		costs[char] += extra
	}
	return costs
}()

// costlyNames are the names of secrets and the starts of tokens, by their first byte. The rules look at the
// text around each of them.
var costlyNames = func() *[256][]string {
	names := new([256][]string)
	for _, name := range []string{
		"token", "secret", "key", "code", "pass", "auth", "cookie", "eyj", "sk-", "basic", "private key", "$argon2",
		"hook", "discord", "telegram", ".com/",
	} {
		first := name[0]
		names[first] = append(names[first], name)
		if isLower(first) {
			names[first-0x20] = append(names[first-0x20], name)
		}
	}
	return names
}()

// cost returns the work of the rules for a text, as a number of usual characters.
func cost(text string) int {
	total := 0
	// The digits of a run with one space or one hyphen between two digits, and the groups of digits.
	run, groups, isLong := 0, 0, false
	for i := range len(text) {
		char := text[i]
		total += int(charCosts[char])
		if isDigit(char) {
			if i == 0 || !isDigit(text[i-1]) {
				groups++
			}
			run++
			isLong = isLong || run == shortestCard
			continue
		}
		if (char != ' ' && char != '-') || i == 0 || !isDigit(text[i-1]) {
			run = 0
		}
		for _, name := range costlyNames[char] {
			if startsWith(text[i:], name) {
				if char == '.' || name == "hook" || name == "discord" || name == "telegram" {
					total += webhookCost
				} else {
					total += nameCost
				}
			}
		}
	}
	if isLong {
		// A search for a card number starts at each group of digits.
		total += digitsCost * groups
	}
	return total
}
