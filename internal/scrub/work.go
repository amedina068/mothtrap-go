package scrub

import "strings"

// The text comes from unknown people. A rule that starts a search at each key can read the same
// bytes many times, for example to find the quote that ends a value. So each search of the rules for
// fields and for JSON reads through a source, which counts the bytes. After too many bytes, a search
// ends at once, and the rule puts "[Filtered]" in place of the rest of the text.

const (
	// maxReads is the number of times that the searches can read a text. A usual text needs 5 or
	// fewer.
	maxReads = 16
	// freeReads is the number of bytes that the searches can read in each text, also in a short one.
	freeReads = 1024
)

// work counts the bytes that the searches of one rule read in one text.
type work struct {
	read, limit int
	// forSDK is false in the tests that compare the package with the server.
	forSDK bool
}

// source is a text with the count of its work.
type source struct {
	text string
	*work
}

// testHookWork is not nil only in a test. The test changes the limit of each work, or reads its count.
var testHookWork func(text string, w *work)

func newSource(text string, forSDK bool) source {
	s := source{text: text, work: &work{limit: len(text)*maxReads + freeReads, forSDK: forSDK}}
	if testHookWork != nil {
		testHookWork(text, s.work)
	}
	return s
}

// before returns the text before the index, with the same count.
func (s source) before(end int) source { return source{text: s.text[:end], work: s.work} }

func (s source) len() int { return len(s.text) }

// at returns the byte at the index, or none.
func (s source) at(index int) int { return byteAt(s.text, index) }

func (s source) part(start, end int) string { return part(s.text, start, end) }

// isOver tells if the searches read too many bytes. The results of the last searches are then not
// correct, so the rule must not use them.
func (s source) isOver() bool { return s.read > s.limit }

// count adds the bytes that a search read. A search that has its own loop calls it at its end.
func (s source) count(bytes int) {
	if bytes > 0 {
		s.read += bytes
	}
}

// run returns the number of bytes from the index that are in the set.
func (s source) run(start int, chars *set) int {
	if start >= len(s.text) {
		return 0
	}
	if s.isOver() {
		return len(s.text) - start
	}
	size := length(s.text[start:], chars)
	s.count(size)
	return size
}

// skipSpace returns the index of the first byte from the index that is not white space.
func (s source) skipSpace(start int) int { return start + s.run(start, spaces) }

// slashes returns the number of backslashes from the index.
func (s source) slashes(start int) int { return s.run(start, slashChars) }

// back returns the number of bytes before the end, and not before the start, that are in the set.
func (s source) back(start, end int, chars *set) int {
	if s.isOver() || start > end || end > len(s.text) {
		return 0
	}
	index := end
	for index > start && chars[s.text[index-1]] {
		index--
	}
	s.count(end - index)
	return end - index
}

// find returns the first index from the start, and before the end, that is in the set. It returns
// none when there is no such byte.
func (s source) find(start, end int, chars *set) int {
	end = min(end, len(s.text))
	if s.isOver() || start > end {
		return none
	}
	for i := start; i < end; i++ {
		if chars[s.text[i]] {
			s.count(i - start)
			return i
		}
	}
	s.count(end - start)
	return none
}

// findBack returns the last index before the end, and not before the start, that has the byte.
func (s source) findBack(start, end int, char byte) int {
	if s.isOver() || start > end || end > len(s.text) {
		s.count(1)
		return none
	}
	found := strings.LastIndexByte(s.text[start:end], char)
	// A walk over adjacent quotes finds each one at a distance of 0. Each step counts one byte more,
	// or a long walk has no cost.
	if found < 0 {
		s.count(end - start + 1)
		return none
	}
	s.count(end - start - found)
	if s.isOver() {
		return none
	}
	return start + found
}

// edits has the changes of one rule to a text. It copies the text only when the rule changes it.
type edits struct {
	text    string
	output  strings.Builder
	copied  int
	changed bool
}

// replace puts the new text in place of the bytes from the start to the end. The changes must come
// in the order of the text.
func (e *edits) replace(start, end int, text string) {
	if !e.changed {
		e.changed = true
		e.output.Grow(len(e.text) + len(filtered))
	}
	e.output.WriteString(part(e.text, e.copied, start))
	e.output.WriteString(text)
	e.copied = end
}

// finish returns the new text. The second result tells if a rule changed the text.
func (e *edits) finish() (string, bool) {
	if !e.changed {
		return e.text, false
	}
	e.output.WriteString(from(e.text, e.copied))
	return e.output.String(), true
}
