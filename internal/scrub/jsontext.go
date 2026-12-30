package scrub

import (
	"strings"
	"unicode"
)

// This file has the key rules for JSON text. The text can have no end, because the app or the SDK
// cut it.

const (
	// maxStringDepth is the maximum number of JSON strings in JSON strings. A deeper one becomes
	// "[Filtered]": each level can double the backslashes of the levels in it.
	maxStringDepth = 4
	// maxBlocks is the maximum number of parents that filterJSON remembers.
	maxBlocks = 512
	// maxStatusDigits is the length of the largest number that stays under a key such as "code" in a
	// text. It is the status of an answer, and not a code of one use.
	maxStatusDigits = 3
	// stateKey is the key that is next to "code" in the answer of an OAuth server.
	stateKey = "state"
)

var (
	jsonMarks     = setOf("\"{}[]")
	jsonOpens     = setOf("{[")
	jsonStarts    = setOf("\"{[")
	beforeQuote   = setOf(":,[{")
	afterBlock    = setOf("{[,")
	afterText     = setOf(":,")
	endsJSONValue = setOf(",}]")
	endsWord      = setOf(",}]\"")
	slashChars    = setOf("\\")
)

// isJSON tells if the text starts as a JSON object, a JSON list or a JSON string. An app that encodes
// JSON text two times makes a JSON string.
func isJSON(text string) bool {
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	if text == "" {
		return false
	}
	if text[0] == '"' {
		s := newSource(text, false)
		next := s.at(s.skipSpace(jsonStringEnd(s, 0)))
		return next == none || afterText.has(next)
	}
	return jsonOpens[text[0]] && !strings.HasPrefix(text, filtered)
}

// isEscaped tells if the text is JSON text whose quotes have backslashes, for example
// `{\"session\":\"x\"}`. A tool that writes a JSON string with no quotes around it makes such a text.
// filterJSON cannot read it.
func isEscaped(text string) bool {
	for i := range len(text) {
		if !jsonOpens[text[i]] && !spaces[text[i]] {
			return text[i] == '\\'
		}
	}
	return false
}

// jsonEnd returns the index after the JSON at the start of the text. Other text can come after it, for
// example `{"id":5} password="x"`. There, a quote is not a quote of JSON. The JSON can be many objects,
// for example one on each line.
func jsonEnd(s source) int {
	depth := 0
	// The last byte that is not white space.
	before := byte(' ')
	for index := 0; index < s.len(); index++ {
		char := s.text[index]
		switch {
		case char == '"':
			index = jsonStringEnd(s, index) - 1
			before = char
			continue
		case char == '\'' && beforeQuote[before]:
			index = quoteEnd(s, index) - 1
			before = char
			continue
		case char == '{' || char == '[':
			depth++
		case (char == '}' || char == ']') && depth == 1:
			next := s.at(s.skipSpace(index + 1))
			// `user[token]=x` and `"user[token]"` are keys.
			after := s.at(index + 1)
			if after != '"' && after != '=' && next != none && !afterBlock.has(next) {
				s.count(index)
				return index + 1
			}
			depth = 0
		case char == '}' || char == ']':
			depth = max(0, depth-1)
		}
		if !spaces[char] {
			before = char
		}
	}
	s.count(s.len())
	return s.len()
}

// A block is an object or a list of JSON text.
type block struct {
	// parent is the key that has it.
	parent string
	// inAnswer and inSession are the facts of the rules for its keys.
	inAnswer, inSession bool
	start               int
}

// A jsonScan applies the key rules to JSON text.
type jsonScan struct {
	source
	full   string
	edits  edits
	rules  rules
	depth  int
	isBody bool
	block  block
	outer  []block
	// tooDeep is the number of blocks around the index that outer does not have.
	tooDeep int
	// last is the last key. It is the parent of the next object or list.
	last string
	// states has the start of each object that has the key "state".
	states map[int]bool
	// isOAuth is nil when the scan did not look for the parameters of an OAuth request.
	isOAuth *bool
}

// filterJSON applies the key rules to JSON text. Each `"key": value` with a sensitive key becomes
// `"key": "[Filtered]"`. The value can be a string, an object, a list or a scalar, and it can end at
// the end of the text with no closing quote or bracket.
//
// parent is the key that has the text. A list gives its own key to its items. A string that has JSON
// text gets the same rules.
//
// With isBody, the text is a request body, and each value of a sensitive key changes. Else null and
// the other values of stays stay. depth is the number of JSON strings around the text.
func filterJSON(text, parent string, isBody bool, depth int, r rules) (string, bool) {
	s := newSource(text, r.forSDK())
	// A body is JSON up to its end, also when it is not correct JSON.
	end := len(text)
	if !isBody {
		end = min(end, jsonEnd(s))
	}
	scan := jsonScan{
		source: s.before(end),
		full:   text,
		edits:  edits{text: text},
		rules:  r,
		depth:  depth,
		isBody: isBody,
		block:  block{parent: parent, inAnswer: r.inAnswer, inSession: r.inSession},
		last:   parent,
	}
	return scan.scan()
}

func (s *jsonScan) scan() (string, bool) {
	index := 0
	for {
		found := s.find(index, s.len(), jsonMarks)
		if found == none {
			break
		}
		index = found
		if char := s.text[index]; char != '"' {
			s.bracket(char, index)
			index++
			continue
		}
		next, isDone := s.quoted(index)
		if !isDone {
			break
		}
		index = next
	}
	if s.isOver() {
		// The rules did not read the text after this index.
		s.edits.replace(index, len(s.full), filtered)
	}
	return s.edits.finish()
}

func (s *jsonScan) bracket(char byte, index int) {
	switch {
	case jsonOpens[char] && len(s.outer) < maxBlocks:
		s.outer = append(s.outer, s.block)
		inner := s.rulesHere().under(s.last)
		s.block = block{parent: s.last, inAnswer: inner.inAnswer, inSession: inner.inSession, start: index}
	case jsonOpens[char]:
		s.tooDeep++
	case s.tooDeep > 0:
		s.tooDeep--
	case len(s.outer) > 0:
		s.block = s.outer[len(s.outer)-1]
		s.outer = s.outer[:len(s.outer)-1]
		s.last = s.block.parent
	}
}

func (s *jsonScan) rulesHere() rules {
	r := s.rules
	r.inAnswer, r.inSession = s.block.inAnswer, s.block.inSession
	return r
}

// quoted reads the string at the index. If it is a key, it also reads its value. It returns the index
// where the scan goes on. isDone is false after the limit of work.
func (s *jsonScan) quoted(index int) (next int, isDone bool) {
	end := jsonStringEnd(s.source, index)
	colon := s.skipSpace(end)
	if s.isOver() {
		return index, false
	}
	text := part(s.full, index, end)
	r := s.rulesHere()
	if s.at(colon) != ':' {
		if clean, changed := filterJSONString(text, s.last, s.depth, r.under(s.last)); changed {
			s.edits.replace(index, end, clean)
		}
		return end, true
	}
	key := keyText(text)
	// `"a":="x"` is not JSON, and its value is `"x"`.
	sign := 0
	if s.at(colon+1) == '=' {
		sign = 1
	}
	start := s.skipSpace(colon + 1 + sign)
	rule := r.rule(key, s.block.parent)
	if rule == no && !r.isInput && isCode(key) && s.hasOAuth() {
		rule = r.ofInput().rule(key, s.block.parent)
	}
	if rule == unclear {
		rule = no
		if s.holdsSecret(factsOf(key, s.block.parent, isCode(key) && s.hasState()), start) {
			rule = yes
		}
		if s.isOver() {
			return index, false
		}
	}
	if rule != no && (rule != notObject || s.at(start) != '{') {
		end := s.secretEnd(start, sign > 0)
		if s.isOver() {
			return index, false
		}
		if s.isFiltered(key, start, end, rule, r) {
			s.edits.replace(start, end, `"`+filtered+`"`)
			return max(end, start+1), true
		}
	}
	switch {
	case all(key, digits):
		// A list can be an object with the keys "0", "1" and more.
		s.last = s.block.parent
	case len(key) > maxParent:
		// No rule needs a long parent.
		s.last = ""
	default:
		s.last = key
	}
	return colon + 1, true
}

func (s *jsonScan) hasOAuth() bool {
	if s.isOAuth == nil {
		found := hasOAuth(s.full)
		s.isOAuth = &found
	}
	return *s.isOAuth
}

// hasState tells if the object around the index has the key "state".
func (s *jsonScan) hasState() bool {
	if s.states == nil {
		s.states = objectsWithState(s.source)
	}
	return s.states[s.block.start]
}

// holdsSecret tells if the value at the index is a secret.
func (s *jsonScan) holdsSecret(f facts, start int) bool {
	first := s.at(start)
	if first == '{' {
		if isSecret, isKnown := f.isSecretObject(); isKnown {
			return isSecret
		}
	}
	text := part(s.full, start, jsonValueEnd(s.source, start))
	if value, isValid := decodeJSON(text); isValid {
		return f.holdsSecret(value)
	}
	// A list or an object with no end is a secret.
	return jsonOpens.has(first) || f.isSecretText(strings.Trim(text, `"`))
}

// secretEnd returns the end of the value at the index.
func (s *jsonScan) secretEnd(start int, hasEqual bool) int {
	isText := s.at(start) == '"'
	end := 0
	if hasEqual && isText {
		end = quoteEnd(s.source, start)
	} else {
		end = jsonValueEnd(s.source, start)
	}
	// `"a": "token": "x"` is not JSON. There, the value is a key. In `"a": b {"token":"x"`, the value ends
	// at the second quote of the key.
	for {
		colon := 0
		switch {
		case isText:
			colon = s.skipSpace(end)
		case s.at(end) == '"':
			colon = s.skipSpace(end + 1)
		default:
			return end
		}
		next := s.skipSpace(colon + 1)
		if s.at(colon) != ':' || s.at(next) != '"' {
			return end
		}
		end = jsonValueEnd(s.source, next)
	}
}

// isFiltered tells if the value of a sensitive key goes away.
func (s *jsonScan) isFiltered(key string, start, end int, rule secret, r rules) bool {
	value := part(s.full, start, end)
	if !s.isBody && (value == "" || !jsonStarts[value[0]]) {
		isStatus := rule == common && len(strings.TrimLeft(value, "-")) <= maxStatusDigits && some(value, digits)
		if isStatus || value == "" || stays(key, value) {
			return false
		}
	}
	return !s.isPlain(value, end, key, r)
}

// isPlain tells if the value is true, false, null or empty, also as a text in quotes. More text after
// the value is not JSON, so the value is then not clear. A word of the app filters each value.
func (s *jsonScan) isPlain(value string, end int, key string, r rules) bool {
	text, isText := quotedIn(value, '"', '"')
	if isText && !isPlainText(text) {
		return false
	}
	if !isText && (value == "" || !isPlainValue(value)) {
		return false
	}
	if r.hasAppWord(key) {
		return false
	}
	next := s.at(s.skipSpace(end))
	return next == none || endsJSONValue.has(next)
}

// objectsWithState returns the start of each object that has the key "state". "state" can come after
// "code".
func objectsWithState(s source) map[int]bool {
	objects := map[int]bool{}
	var outer []int
	tooDeep, start, index := 0, 0, 0
	for {
		found := s.find(index, s.len(), jsonMarks)
		if found == none {
			return objects
		}
		index = found + 1
		switch char := s.text[found]; {
		case jsonOpens[char] && len(outer) < maxBlocks:
			outer = append(outer, start)
			start = found
		case jsonOpens[char]:
			tooDeep++
		case char != '"' && tooDeep > 0:
			tooDeep--
		case char != '"':
			if len(outer) > 0 {
				start = outer[len(outer)-1]
				outer = outer[:len(outer)-1]
			}
		default:
			index = jsonStringEnd(s, found)
			if keyText(s.part(found, index)) == stateKey && s.at(s.skipSpace(index)) == ':' {
				objects[start] = true
			}
		}
	}
}

// filterJSONString applies the rules to the text in a JSON string that has its own quotes. It returns
// the new JSON string.
//
// A text can write a backslash and a quote as "\u005c" and "\u0022". The new JSON string has the short
// form, so many levels of JSON in JSON make it much longer than the text. Thus the depth and the length
// have a limit.
func filterJSONString(quoted, parent string, depth int, r rules) (string, bool) {
	if !strings.Contains(quoted, `\`) {
		return quoted, false
	}
	text, isValid := decodeString(quoted)
	if !isValid {
		text = decodeOpenString(from(quoted, 1))
	}
	if !strings.Contains(text, `"`) {
		return quoted, false
	}
	if depth >= maxStringDepth {
		return `"` + filtered + `"`, true
	}
	clean, changed := filterFields(text, parent, depth+1, r)
	if !changed {
		return quoted, false
	}
	out := string(appendString(nil, clean))
	if len(out) > 4*len(quoted)+64 {
		return `"` + filtered + `"`, true
	}
	if !isValid && !isClosed(quoted) {
		out = out[:len(out)-1]
	}
	return out, true
}

// isClosed tells if the last quote ends the string.
func isClosed(quoted string) bool {
	text, hasQuote := strings.CutSuffix(quoted, `"`)
	return text != "" && hasQuote && (len(text)-len(trimEnd(text, slashChars)))%2 == 0
}

// decodeOpenString decodes the usual escapes of a string that is not valid, for example because the
// text is cut. Another escape stays.
func decodeOpenString(text string) string {
	if isClosed(text) {
		text = text[:len(text)-1]
	}
	var out strings.Builder
	out.Grow(len(text))
	for {
		at := strings.IndexByte(text, '\\')
		if at < 0 {
			out.WriteString(text)
			return out.String()
		}
		out.WriteString(text[:at])
		text = text[at:]
		size, char := 2, byte('\\')
		switch next := byteAt(text, 1); {
		case next == '\\' || next == '"' || next == '/':
			char = byte(next)
		case next == 'n':
			char = '\n'
		case next == 'r':
			char = '\r'
		case next == 't':
			char = '\t'
		case strings.HasPrefix(text, `\u0022`):
			size, char = len(`\u0022`), '"'
		default:
			size = 1
		}
		out.WriteByte(char)
		text = text[size:]
	}
}

// keyText returns the text of a JSON key, from the key with its quotes. A key that does not decode
// keeps its raw text.
func keyText(quoted string) string {
	if strings.Contains(quoted, `\`) {
		if text, isValid := decodeString(quoted); isValid {
			return text
		}
	}
	return strings.Trim(quoted, `"`)
}

// jsonStringEnd returns the index after the JSON string that starts at the index. A string with no
// closing quote ends at the end of the text.
func jsonStringEnd(s source, start int) int {
	if s.isOver() {
		return s.len()
	}
	index := start + 1
	for index < s.len() {
		char := s.text[index]
		index++
		if char == '\\' {
			index++
		} else if char == '"' {
			break
		}
	}
	end := min(index, s.len())
	s.count(end - start)
	return end
}

// jsonValueEnd returns the index after the JSON value that starts at the index. An object or a list
// ends at its closing bracket, or at the end of the text. A scalar ends before ",", "}", "]" or white
// space. A value that is not JSON ends at the end of the line at the latest. The "]" of "user[token]" is
// a part of it.
func jsonValueEnd(s source, start int) int {
	switch s.at(start) {
	case none:
		return start
	case '"':
		return jsonStringEnd(s, start)
	case '{', '[':
		return jsonBlockEnd(s, start)
	}
	end := scalarEnd(s, start, true)
	next := s.skipSpace(end)
	after := s.at(next)
	if strings.Contains(s.text[min(end, s.len()):min(next, s.len())], "\n") || after == none || endsWord.has(after) {
		return end
	}
	if stays("", s.part(start, end)) {
		return end
	}
	// `"password": two words` is not JSON.
	return scalarEnd(s, start, false)
}

func jsonBlockEnd(s source, start int) int {
	depth := 0
	for index := start; index < s.len(); index++ {
		switch s.text[index] {
		case '"':
			index = jsonStringEnd(s, index) - 1
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth <= 0 {
				s.count(index - start)
				return index + 1
			}
		}
	}
	s.count(s.len() - start)
	return s.len()
}

// scalarEnd returns the index after a value with no `"` at its start. With isWord, the value ends at
// white space, and not only at the end of the line. A "'", a "`" or a `\"` starts a string that is a
// part of the value, and a `"` ends the value.
func scalarEnd(s source, start int, isWord bool) int {
	index := start
	open := 0
scan:
	for index < s.len() {
		char := s.text[index]
		isFirst := index == start
		before := s.at(index - 1)
		after := s.at(index + 1)
		switch {
		case char == '[':
			open++
		case char == ']' && open > 0:
			open--
		case char == '"' && !isFirst && before == '=' && after != none && !endsJSONValue.has(after):
			// `a="b c"` is one value.
			index = quoteEnd(s, index)
			continue
		case char == '"' && !isFirst && !spaces.has(before) && alnum.has(after):
			// `a"b` is one value, and `a "b"` is a value and a key.
		case char == ',' || char == '}' || char == ']' || char == '\n' || char == '\r' || char == '"':
			break scan
		case (char == '\'' || char == '`' || char == '\\') && (isFirst || before == '='):
			index = quoteEnd(s, index)
			continue
		case isWord && spaces[char]:
			break scan
		}
		index++
	}
	end := min(index, s.len())
	s.count(end - start)
	return end
}
