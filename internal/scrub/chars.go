package scrub

import (
	"iter"
	"strings"
	"unicode"
	"unicode/utf8"
)

// filtered is the text that takes the place of a secret.
const filtered = "[Filtered]"

// none is the byte that a read outside the text returns.
const none = -1

// A set is a set of bytes. A byte of 128 or more is a part of a character that is not ASCII.
type set [256]bool

func setOf(chars string) *set {
	s := new(set)
	for i := range len(chars) {
		s[chars[i]] = true
	}
	return s
}

// high returns the same set with each byte that is not ASCII.
func (s *set) high() *set {
	out := *s
	for i := utf8.RuneSelf; i < len(out); i++ {
		out[i] = true
	}
	return &out
}

// not returns the bytes that are not in the set.
func (s *set) not() *set {
	out := new(set)
	for i := range s {
		out[i] = !s[i]
	}
	return out
}

// has tells if the set has the result of a read. none is in no set.
func (s *set) has(char int) bool { return char != none && s[byte(char)] }

const (
	digitChars = "0123456789"
	lowerChars = "abcdefghijklmnopqrstuvwxyz"
	upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	alnumChars = digitChars + lowerChars + upperChars
	spaceChars = " \t\n\f\r"
	quoteChars = "\"'`"
)

var (
	digits  = setOf(digitChars)
	lowers  = setOf(lowerChars)
	uppers  = setOf(upperChars)
	letters = setOf(lowerChars + upperChars)
	alnum   = setOf(alnumChars)
	hexes   = setOf(digitChars + "abcdefABCDEF")
	// spaces has no vertical tab, as the white space of HTML.
	spaces    = setOf(spaceChars)
	notSpaces = spaces.not()
	quotes    = setOf(quoteChars)
	// nameChars has the characters of a key with no quotes. A letter that is not ASCII is also a
	// part of a key.
	nameChars = setOf(alnumChars + "_.-$%~[]").high()
	mailChars = setOf(alnumChars + "._%+-")
	hostChars = setOf(alnumChars + ".-")
	// labelChars has the characters of one part of a host.
	labelChars = setOf(alnumChars + "-")
	wordChars  = setOf(alnumChars + "_")
)

// all tells if each byte of the text is in the set. It is true for an empty text.
func all(text string, s *set) bool {
	for i := range len(text) {
		if !s[text[i]] {
			return false
		}
	}
	return true
}

// some tells if one byte of the text is in the set.
func some(text string, s *set) bool {
	for i := range len(text) {
		if s[text[i]] {
			return true
		}
	}
	return false
}

func areDigits(text string) bool { return text != "" && all(text, digits) }

func isDigit(char byte) bool { return '0' <= char && char <= '9' }
func isLower(char byte) bool { return 'a' <= char && char <= 'z' }
func isUpper(char byte) bool { return 'A' <= char && char <= 'Z' }

// byteAt returns the byte at the index, or none.
func byteAt(text string, index int) int {
	if index < 0 || index >= len(text) {
		return none
	}
	return int(text[index])
}

// part returns the text between two indexes. It is empty when an index is not a border of a
// character in the text.
func part(text string, start, end int) string {
	if start < 0 || start > end || !isBorder(text, start) || !isBorder(text, end) {
		return ""
	}
	return text[start:end]
}

func from(text string, start int) string { return part(text, start, len(text)) }

func isBorder(text string, index int) bool {
	return index == 0 || index == len(text) || (index > 0 && index < len(text) && utf8.RuneStart(text[index]))
}

// length returns the number of bytes at the start of the text that are in the set.
func length(text string, s *set) int {
	for i := range len(text) {
		if !s[text[i]] {
			return i
		}
	}
	return len(text)
}

// trimEnd removes the bytes of the set from the end of the text.
func trimEnd(text string, s *set) string {
	end := len(text)
	for end > 0 && s[text[end-1]] {
		end--
	}
	return text[:end]
}

func isAlphabetic(char rune) bool {
	if char < utf8.RuneSelf {
		return letters[byte(char)]
	}
	return unicode.In(char, unicode.L, unicode.Nl, unicode.Other_Alphabetic)
}

func isAlphanumeric(char rune) bool {
	if char < utf8.RuneSelf {
		return alnum[byte(char)]
	}
	return isAlphabetic(char) || unicode.IsNumber(char)
}

func isCapital(char rune) bool {
	return unicode.IsUpper(char) || unicode.Is(unicode.Other_Uppercase, char)
}

func isNotAlphanumeric(char rune) bool { return !isAlphanumeric(char) }

// startsWithCapital tells if the first character of the text is a capital.
func startsWithCapital(text string) bool {
	char, size := utf8.DecodeRuneInString(text)
	return size > 0 && isCapital(char)
}

// areLetters tells if the text has only letters, and one or more of them.
func areLetters(text string) bool {
	if text == "" {
		return false
	}
	for _, char := range text {
		if !isAlphabetic(char) {
			return false
		}
	}
	return true
}

func hasSpace(text string) bool { return strings.ContainsFunc(text, unicode.IsSpace) }

// lower returns the text in lower case. The capital "İ" becomes two characters, as in the full
// table of Unicode.
func lower(text string) string {
	if strings.Contains(text, "\u0130") {
		text = strings.ReplaceAll(text, "\u0130", "i\u0307")
	}
	return strings.ToLower(text)
}

// lowerASCII changes only the ASCII letters, so it can read a part of a character.
func lowerASCII(text string) string {
	if !some(text, uppers) {
		return text
	}
	out := []byte(text)
	for i, char := range out {
		if isUpper(char) {
			out[i] = char | 0x20
		}
	}
	return string(out)
}

// isSame compares two texts. The case of an ASCII letter makes no difference. word is in lower
// case.
func isSame(text, word string) bool {
	return len(text) == len(word) && startsWith(text, word)
}

// startsWith tells if the text starts with the word, in any case. The word is in lower case.
func startsWith(text, word string) bool {
	if len(text) < len(word) {
		return false
	}
	for i := range len(word) {
		if text[i] != word[i] && (!isUpper(text[i]) || text[i]|0x20 != word[i]) {
			return false
		}
	}
	return true
}

// endsWith is startsWith for the end of the text.
func endsWith(text, word string) bool {
	return len(text) >= len(word) && startsWith(text[len(text)-len(word):], word)
}

// isOneOf tells if the text is one of the words, in any case. The words are in lower case.
func isOneOf(text string, words ...string) bool {
	for _, word := range words {
		if isSame(text, word) {
			return true
		}
	}
	return false
}

// hasWord tells if the text has the word, in any case. The word is in lower case.
func hasWord(text, word string) bool {
	small := word[0]
	capital := small
	if isLower(small) {
		capital = small - 0x20
	}
	for i := range len(text) - len(word) + 1 {
		if (text[i] == small || text[i] == capital) && startsWith(text[i:], word) {
			return true
		}
	}
	return false
}

// split gives the parts of the text between the bytes of the set. An empty part is also a part.
func split(text string, s *set) iter.Seq[string] {
	return func(yield func(string) bool) {
		start := 0
		for i := range len(text) {
			if s[text[i]] {
				if !yield(text[start:i]) {
					return
				}
				start = i + 1
			}
		}
		yield(text[start:])
	}
}

// splitBack is split from the end of the text to its start.
func splitBack(text string, s *set) iter.Seq[string] {
	return func(yield func(string) bool) {
		end := len(text)
		for i := len(text) - 1; i >= 0; i-- {
			if s[text[i]] {
				if !yield(text[i+1 : end]) {
					return
				}
				end = i
			}
		}
		yield(text[:end])
	}
}

// lastPart returns the text after the last byte of the set.
func lastPart(text string, s *set) string {
	for i := len(text) - 1; i >= 0; i-- {
		if s[text[i]] {
			return text[i+1:]
		}
	}
	return text
}

// quotedIn returns the text between two characters, for example between "<" and ">".
func quotedIn(text string, open, end byte) (string, bool) {
	if len(text) < 2 || text[0] != open || text[len(text)-1] != end {
		return "", false
	}
	return text[1 : len(text)-1], true
}
