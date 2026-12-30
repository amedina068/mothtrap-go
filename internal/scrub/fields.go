package scrub

import (
	"slices"
	"strings"
	"unicode"
)

// This file has the rules for a key with a value in a text: `"password": "x"`, `password=x`,
// `password: x`. The key rules decide which value becomes "[Filtered]".
//
// The scan looks for the sign between a key and its value. Then it reads the key before the sign and the
// value after it. A key ends at the sign before it, and the scan goes on after a value that it filters. So
// each rule reads a character a fixed number of times. work stops a hostile text that finds an exception.

const (
	// maxShort is the maximum length of a key in quotes and of a value in parentheses.
	maxShort = 256
	// maxHost is the longest name of a host.
	maxHost = 253
)

// sign is the sign between a key and its value.
type sign uint8

const (
	colon  sign = iota // `:`
	equal              // `=`
	assign             // `:=`
	arrow              // `=>`
)

// A quote is a quote with the backslashes before it. A quote in JSON text that is a string of other
// JSON text has one or more of them. The char is 0 when there is no quote.
type quote struct {
	char    byte
	slashes int
}

func quoteAt(s source, index int) quote {
	slashes := s.slashes(index)
	if char := s.at(index + slashes); quotes.has(char) {
		return quote{char: byte(char), slashes: slashes}
	}
	return quote{}
}

func (q quote) exists() bool { return q.char != 0 }

func (q quote) size() int {
	if q.char == 0 {
		return 0
	}
	return q.slashes + 1
}

// isSQL tells if two quotes in the text are one quote, as in SQL.
func (q quote) isSQL() bool { return q == quote{char: '\''} }

func (q quote) String() string { return strings.Repeat(`\`, q.slashes) + string(rune(q.char)) }

// A key is the key before a sign.
type key struct {
	name  string
	quote quote
	// isSpaced: white space comes between the key and the sign.
	isSpaced bool
	// before is the byte before a key with no quotes, or none.
	before int
	secret secret
}

var (
	signChars      = setOf(":=")
	equalSigns     = setOf("=")
	parentheses    = setOf("()")
	closeMarks     = setOf(")")
	tabs           = setOf(" \t")
	lineMarks      = setOf("\n\r")
	signOrLine     = setOf("=\n\r")
	quotedKeyEnds  = setOf(quoteChars + "\\\n\r")
	parameterEnds  = setOf("&,;<>" + spaceChars + quoteChars)
	jsonValueEnds  = setOf(",}]\\" + spaceChars + quoteChars)
	headerEnds     = setOf(",;" + spaceChars + quoteChars)
	fieldNameChars = setOf(alnumChars + "_$-")
	hostNameChars  = setOf(lowerChars + digitChars + ".-")
	moreChars      = setOf(alnumChars + "!$#@%^*_+-/~").high()
	bareStops      = setOf("<>&,;()[]{}\\" + spaceChars + quoteChars)
	pairMarks      = setOf("&,;")
	parameterMarks = setOf("?&;")
	afterPlain     = setOf(",;)]}&<>")
	afterSpace     = setOf("\\+.|" + quoteChars)
	afterEmpty     = setOf(",;:.&()[]{}<>/?|+" + spaceChars + quoteChars)
	opensText      = setOf("=:({[," + spaceChars)
	opensInside    = setOf("=:({[,<>" + spaceChars)
	closesText     = setOf(",;)]}" + spaceChars)
	hostEnds       = setOf(":/?#&,;)]}>\\" + spaceChars + quoteChars)
	// sourceStops are the marks of a template in a source line.
	sourceStops = setOf("$%{<")
	valueMarks  = setOf(",;.)]}")
	wordOrDot   = setOf(alnumChars + "_.")
	lowerWord   = setOf(lowerChars + "_")
	tagMarks    = setOf("<>")
	lessMarks   = setOf("<")
	nameOrColon = func() *set {
		s := *nameChars
		s[':'] = true
		return &s
	}()
	listEnds = setOf("]\n\r")
)

// oauthNames are the parameters that come with the "code" of an OAuth request.
var oauthNames = []string{"grant_type", "redirect_uri", "code_verifier"}

// hasOAuth tells if the text has a parameter of an OAuth request. There, "code" is a credential.
func hasOAuth(text string) bool {
	return slices.ContainsFunc(oauthNames, func(name string) bool { return strings.Contains(text, name) })
}

// filterFields applies the key rules to free text. JSON text also gets the rules of filterJSON, which know
// the parent of a key. depth is the number of JSON strings around the text.
func filterFields(text, parent string, depth int, r rules) (string, bool) {
	if r.isSource || isEscaped(text) || !isJSON(text) {
		return scanFields(newSource(text, r.forSDK()), 0, r)
	}
	c := cleaner{text: text}
	c.apply(func(text string) (string, bool) { return filterJSON(text, parent, false, depth, r) })
	c.apply(func(text string) (string, bool) {
		s := newSource(text, r.forSDK())
		return scanFields(s, jsonEnd(s), r)
	})
	return c.text, c.changed
}

// A fieldScan applies the key rules to one text.
type fieldScan struct {
	source
	// jsonEnd is the end of the JSON at the start of the text.
	jsonEnd int
	rules   rules
	edits   edits
	// floor is the end of the last value that the scan filtered. No key starts before it.
	floor int
	// No `key: value` before the index clear has a secret value.
	clear int
	// No ")" comes between a value and the index noClose.
	noClose int
	// No "=" comes between a "Digest" header and the index noEqual.
	noEqual int
	// Each header value that starts before the index headerClear has "[Filtered]".
	headerClear int
	// isOAuth is nil when the scan did not look for the parameters of an OAuth request.
	isOAuth *bool
	// nextPair has the last value that isParameter read, and tells if `&name=` comes after it.
	nextPair struct {
		start, end int
		isPair     bool
	}
	// lastRun has the last text with no white space that lastAt read, and the index of its last "@".
	lastRun struct{ start, end, at int }
	// line has the last index that stringAt read, and the quote of the string that has it.
	line struct {
		at    int
		quote byte
	}
}

// scanFields filters the values. The text before jsonEnd is JSON.
func scanFields(s source, jsonEnd int, r rules) (string, bool) {
	scan := &fieldScan{source: s, jsonEnd: jsonEnd, rules: r, edits: edits{text: s.text}}
	return scan.scan()
}

func (s *fieldScan) scan() (string, bool) {
	index := 0
	for {
		at := s.find(index, s.len(), signChars)
		// After the limit, run returns the rest of the text, and "::" and "==" jump over it. So the
		// check comes before each jump.
		if at == none || s.isOver() {
			break
		}
		after := s.at(at + 1)
		mark, size := equal, 1
		switch isColon := s.text[at] == ':'; {
		case isColon && after == ':':
			index = at + s.run(at, colonMarks)
			continue
		case isColon && after == '=':
			mark, size = assign, 2
		case isColon:
			mark = colon
		case after == '>':
			mark, size = arrow, 2
		case after == '=':
			// `a == b` and `a === b` compare two values. But the value of `token==x` is `=x`.
			end := at + s.run(at, equalSigns)
			before, next := s.at(at-1), s.at(end)
			if before == none || spaces.has(before) || next == none || spaces.has(next) {
				index = end
				continue
			}
		}
		index = at + size
		end := none
		if k, has := s.key(at, mark); has && s.isSecret(&k, mark, at, index) {
			if k.secret == unclear {
				k.secret = yes
			}
			end = s.value(&k, mark, index)
		}
		if s.isOver() {
			break
		}
		if end != none {
			s.floor, index = end, end
		} else if after == '=' {
			index = at + 1 + s.run(at+1, equalSigns)
		}
	}
	if s.isOver() {
		// The rules did not read the text after the last sign.
		s.edits.replace(index, s.len(), filtered)
	}
	return s.edits.finish()
}

// backFrom returns the number of bytes before the end, and not before the floor, that are in the set.
func (s *fieldScan) backFrom(end int, chars *set) int { return s.back(s.floor, end, chars) }

// key reads the sensitive key that ends before the sign.
func (s *fieldScan) key(signAt int, mark sign) (found key, has bool) {
	space := s.backFrom(signAt, spaces)
	end := signAt - space
	if end <= s.floor {
		return key{}, false
	}
	if s.text[end-1] == ')' {
		if mark == equal && s.at(signAt+1) == '(' {
			return s.column(end - 1)
		}
		end--
	}
	if end > s.floor && quotes[s.text[end-1]] {
		return s.quotedKey(end, space > 0, mark)
	}
	if some(s.text[end:signAt], lineMarks) {
		return key{}, false
	}
	start := end - s.backFrom(end, nameChars)
	name := s.part(start, end)
	if name == "" {
		return key{}, false
	}
	rule := s.rules.textRule(name)
	// `access key: x` and `security code = x`.
	if rule != yes && start > s.floor+1 && s.text[start-1] == ' ' && isOneOf(name, "key", "code", "number", "id") {
		two := s.part(start-1-s.backFrom(start-1, nameChars), end)
		if len(two) <= maxShort && s.rules.textRule(two) == yes {
			name, rule = two, yes
		}
	}
	if rule != yes && strings.Contains(name, "%5") {
		name = strings.NewReplacer("%5B", "[", "%5D", "]", "%5b", "[", "%5d", "]").Replace(name)
		// Only a query and a form have these escapes.
		rule = s.rules.ofInput().textRule(name)
	}
	if rule == no && s.isParameter(name, start, signAt, mark) {
		rule = s.rules.ofInput().textRule(name)
	}
	return key{name: name, isSpaced: space > 0, before: s.at(start - 1), secret: rule}, rule != no
}

// isSecret looks at the value of a key when the name does not tell enough. The value starts at or after
// the index at.
func (s *fieldScan) isSecret(k *key, mark sign, signAt, at int) bool {
	if s.rules.isSource && !s.isSourceSecret(k, mark, signAt, at) {
		return false
	}
	isJSON := mark == colon && k.quote == quote{char: '"'}
	if isJSON && at <= s.jsonEnd {
		// filterJSON knows the parent "errors" of `"password": ["The password is too short."]`.
		start := s.skipSpace(at)
		if value, isValid := decodeJSON(s.part(start, jsonValueEnd(s.source, start))); isValid {
			if isMessageValue(value) {
				return false
			}
			if k.secret == unclear {
				return factsOf(k.name, "", false).holdsSecret(value)
			}
		}
	}
	if k.secret != unclear {
		return true
	}
	// The start of a value tells if it is random.
	start := s.skipSpace(at)
	open := quoteAt(s.source, start)
	start += open.size()
	rest := s.text[min(start, s.len()):min(start+maxShort, s.len())]
	var value string
	if open.exists() {
		if end := strings.IndexByte(rest, open.char); end >= 0 {
			rest = rest[:end]
		}
		value = strings.ToValidUTF8(rest, "\uFFFD")
	} else {
		value = firstValue(strings.ToValidUTF8(firstPart(rest, spacesAndQuotes), "\uFFFD"))
	}
	return factsOf(k.name, "", false).isSecretText(value)
}

var spacesAndQuotes = setOf(spaceChars + quoteChars)

// isSourceSecret tells if a sensitive key in a source line can have a secret. In
// `token = request.Token`, the value is code.
func (s *fieldScan) isSourceSecret(k *key, mark sign, signAt, at int) bool {
	if k.quote.exists() {
		if strings.ContainsAny(k.name, "()$") {
			// The code between two strings, for example in `"a" + token() + ":"`.
			return false
		}
		if mark == colon {
			return quoteAt(s.source, s.skipSpace(at)).exists()
		}
	} else {
		first := s.at(at)
		isEscape := first == '%' && hexAt(s.text, at+1) != none
		if mark == equal && !k.isSpaced && first != none && (!sourceStops.has(first) || isEscape) {
			// The name can be the secret in a script.
			return true
		}
		if mark == colon {
			// `Password: "x"` in a struct, or `password: hunter2` in a file that is not code. prose
			// looks at the value.
			value := at + s.run(at, tabs)
			return alnum.has(s.at(value)) || quoteAt(s.source, value).exists()
		}
	}
	if mark == arrow && !s.rules.hasStrong(k.name) {
		return false
	}
	return s.isLiteral(k, mark, signAt, at)
}

// isLiteral tells if the value in a source line is a text: `token := "x"` and `connect("token=x")`.
func (s *fieldScan) isLiteral(k *key, mark sign, signAt, at int) bool {
	around := s.stringAt(signAt)
	value := s.skipSpace(at)
	if open := quoteAt(s.source, value); open.exists() {
		// In `strings.Trim(token, "=")`, the quote ends the text.
		return open != quote{char: around} || (!k.isSpaced && alnum.has(s.at(value+open.size())))
	}
	first := s.at(value)
	return around != 0 && mark != arrow && first != none && !sourceStops.has(first)
}

// stringAt returns the quote of the string in the source line that has the index, or 0.
func (s *fieldScan) stringAt(index int) byte {
	at, open := s.line.at, s.line.quote
	for ; at < index; at++ {
		char := s.text[at]
		switch {
		case open == 0 && quotes[char]:
			open = char
		case open != 0 && char == '\\':
			at++
		case char == open:
			open = 0
		}
	}
	s.line.at, s.line.quote = at, open
	return open
}

// isParameter tells if "code" or "key" before a sign is a parameter of a query or a form, for example in
// "/login?code=x", in "code=x&state=y" and in the text of an OAuth request. In other texts,
// "code=card_declined" is the cause of an error.
func (s *fieldScan) isParameter(name string, start, signAt int, mark sign) bool {
	if s.rules.isInput || !isCodeOrKey(name) {
		return false
	}
	switch s.at(start - 1) {
	case '?', '&', '#':
		return true
	}
	if strings.HasSuffix(s.text[:start], "&amp;") {
		return true
	}
	if mark == equal {
		// Many keys can have the same text after them. The scan reads it one time.
		if pair := &s.nextPair; signAt+1 < pair.start || signAt+1 > pair.end {
			pair.start = signAt + 1
			pair.end = pair.start + s.run(pair.start, notParameterEnds)
			next := pair.end + 1 + s.run(pair.end+1, nameChars)
			pair.isPair = s.at(pair.end) == '&' && s.at(next) == '='
		}
		if s.nextPair.isPair {
			return true
		}
	}
	return isCode(name) && s.hasOAuth()
}

var (
	notParameterEnds = parameterEnds.not()
	notQuotedKeyEnds = quotedKeyEnds.not()
	notParentheses   = parentheses.not()
	notJSONValueEnds = jsonValueEnds.not()
	notHeaderEnds    = headerEnds.not()
	notLineMarks     = lineMarks.not()
	notListEnds      = listEnds.not()
	notTagMarks      = tagMarks.not()
	notLess          = lessMarks.not()
)

func (s *fieldScan) hasOAuth() bool {
	if s.isOAuth == nil {
		found := hasOAuth(s.text)
		s.isOAuth = &found
	}
	return *s.isOAuth
}

// quotedKey reads a key in quotes. end is the index after its last quote.
func (s *fieldScan) quotedKey(end int, isSpaced bool, mark sign) (found key, has bool) {
	open := quote{char: s.text[end-1], slashes: s.backFrom(end-1, slashChars)}
	nameEnd := end - open.size()
	size := s.back(max(s.floor, nameEnd-maxShort), nameEnd, notQuotedKeyEnds)
	start := nameEnd - size
	if size == 0 || start <= s.floor || s.text[start-1] != open.char || s.backFrom(start-1, slashChars) != open.slashes {
		return key{}, false
	}
	name := s.part(start, nameEnd)
	// filterJSON knows the parent of a key such as "code", and the fields of "session". It reads only
	// the keys in `"` before a colon.
	isJSON := end <= s.jsonEnd && open.char == '"' && mark == colon
	if isJSON {
		if rule := s.rules.rule(name, ""); rule == common || rule == notObject {
			return key{}, false
		}
	}
	rule := s.rules.textRule(name)
	if rule == no && !isJSON && !s.rules.isInput && isCode(name) && s.hasOAuth() {
		rule = s.rules.ofInput().textRule(name)
	}
	return key{name: name, quote: open, isSpaced: isSpaced, before: none, secret: rule}, rule != no
}

// column reads the columns of a database error: `Key (user_id, token)=(5, x)`. The key is sensitive when
// one of the columns is sensitive.
func (s *fieldScan) column(end int) (found key, has bool) {
	size := s.back(max(s.floor, end-maxShort), end, notParentheses)
	if s.at(end-size-1) != '(' {
		return key{}, false
	}
	for name := range split(s.part(end-size, end), optionBorder) {
		name = strings.Trim(strings.TrimSpace(name), `"`)
		if s.rules.textRule(name) == yes {
			return key{name: name, before: none, secret: yes}, true
		}
	}
	return key{}, false
}

// value filters the value that starts at or after the index. It returns the end of the value, or none when
// the value stays.
func (s *fieldScan) value(k *key, mark sign, at int) int {
	if mark == equal && s.at(at) == '=' && quoteAt(s.source, at+1).exists() {
		// `token=="x"`
		at++
	}
	line := s.run(at, tabs)
	isProse := !k.quote.exists() && (mark == colon || mark == arrow)
	space := line
	if !isProse {
		space = s.run(at, spaces)
	}
	if open := quoteAt(s.source, at+space); open.exists() {
		return s.quotedValue(k, mark, at, at+space, open)
	}
	if mark == equal || mark == assign {
		// In `password= user=ana`, the password is empty.
		isEmpty := mark == equal && !k.isSpaced && line > 0
		isCommon := mark == equal && !k.isSpaced
		if isEmpty || line < space || (k.secret == common && !isCommon) {
			return none
		}
		return s.assigned(k, at+line)
	}
	at += space
	switch {
	case k.secret == common:
		return none
	case k.quote.exists():
		return s.jsonValue(k, at)
	case mark == colon:
		return s.prose(k, at)
	case isPassword(k.name):
		// A dump of a map: `[password] => hunter@db.test`.
		if end := s.loginEnd(k, at, s.bareEnd(at, false)); end != none {
			return s.replace(at, end, quote{})
		}
	}
	return none
}

// quotedValue filters a value in quotes. at is the index after the sign, and start is the index of the
// quote.
func (s *fieldScan) quotedValue(k *key, mark sign, at, start int, open quote) int {
	isProse := !k.quote.exists() && (mark == colon || mark == arrow)
	// `code: 'E1'` is prose, and `code = 'x'` is not.
	isCommon := mark == equal || (mark == colon && k.quote.exists())
	if (k.secret == common && !isCommon) || (isProse && s.isParserError(k, at)) ||
		(!k.quote.exists() && s.closes(start, open)) {
		return none
	}
	start += open.size()
	end := valueEnd(s.source, start, open)
	if s.isPlain(start, end, open) {
		return none
	}
	return s.replace(start, end, quote{})
}

// isPlain tells if the text is empty, or is true, false or null in quotes. When more text touches the last
// quote, the value is not clear: `""x""`.
func (s *fieldScan) isPlain(start, end int, open quote) bool {
	// In SQL, two quotes start a text or are an empty text. valueEnd reads them as a quote in a text.
	if open.isSQL() && s.at(start) == '\'' {
		end = start
	}
	if !isPlainText(s.part(start, end)) || end >= s.len() {
		return false
	}
	after := end + open.size()
	next := s.skipSpace(after)
	char := s.at(next)
	return char == none || afterPlain.has(char) || (next > after && !afterSpace.has(char))
}

// closes tells if the quote after a sign ends the text around the key, so the value is empty:
// `url="https://a.test/?token=" password="x"`. If the scan reads it as the start of a value, the value goes
// to the start of the next one, and the next secret stays.
func (s *fieldScan) closes(at int, open quote) bool {
	start := at + open.size()
	if next := s.at(start); next != none && !afterEmpty.has(next) {
		return false
	}
	end := nextQuote(s.source, start, open)
	if end == start && end < s.len() {
		// `password=""` has an empty value.
		return false
	}
	isInside := s.isInside(at, open)
	if end >= s.len() {
		return isInside
	}
	if s.slashes(end) != open.slashes {
		// This quote ends the text around both quotes.
		return isInside && !strings.ContainsFunc(s.part(start, end), isAlphanumeric)
	}
	// The next quote starts a text when a sign or a space is before it.
	opens := opensText.has(s.at(end - 1))
	after := s.at(end + open.size())
	if isInside {
		return opens || alnum.has(after)
	}
	return opens && after != none && !closesText.has(after)
}

// isInside tells if the last quote of the same form before the index starts a text.
func (s *fieldScan) isInside(at int, open quote) bool {
	end := at
	for {
		index := s.findBack(s.floor, end, open.char)
		if index == none {
			return false
		}
		slashes := s.backFrom(index, slashChars)
		start := index - slashes
		if slashes == open.slashes {
			// The quote at the floor ends the value that the scan filtered.
			isEnd := s.floor > 0 && start == s.floor
			before := s.at(start - 1)
			return !isEnd && (before == none || opensInside.has(before))
		}
		end = start
	}
}

// isParserError: `Unexpected token: '}'` tells about the text that a parser reads.
func (s *fieldScan) isParserError(k *key, at int) bool {
	return isSame(k.name, "token") && endsWith(s.text[:at], "expected token:")
}

// jsonValue filters the value after a key in quotes and a colon. A word with no quotes, such as null or
// active, tells nothing about a secret.
func (s *fieldScan) jsonValue(k *key, at int) int {
	if s.isBlock(at) {
		end := blockEnd(s.source, at)
		if isPlainValue(s.part(at, end)) {
			return none
		}
		return s.replace(at, end, k.quote)
	}
	end := at + s.run(at, notJSONValueEnds)
	value := s.part(at, end)
	if !some(value, digits) || stays(k.name, value) {
		return none
	}
	return s.replace(at, end, k.quote)
}

// assigned filters the value after "=".
func (s *fieldScan) assigned(k *key, at int) int {
	if s.at(at) == '(' {
		last := at + 1 + 4*maxShort
		end := s.find(min(max(s.noClose, at+1), last), last, closeMarks)
		if end == none {
			s.noClose = last
		} else if end > at+1 {
			if cut := s.cutEnd(k, end); cut != none {
				return s.replace(at, cut, quote{})
			}
			if s.part(at+1, end) == filtered {
				return none
			}
			return s.replace(at+1, end, quote{})
		}
	}
	end := 0
	if k.secret == yes && s.isBlock(at) {
		end = blockEnd(s.source, at)
	} else {
		isParameter := parameterMarks.has(k.before)
		end = s.bareEnd(at, isParameter)
		// `authorization=Basic x`
		if next := end + s.run(end, blanks); next > end && isScheme(s.part(at, end)) {
			if last := s.bareEnd(next, isParameter); s.isToken(next, last) {
				end = last
			}
		}
	}
	value := s.part(at, end)
	if strings.HasPrefix(value, filtered+"@") && s.isHostAt(at+len(filtered)+1) {
		// `password=[Filtered]@db.test`
		return at + len(filtered)
	}
	// `password=&user=ana@example.com`
	hasNone := value == "" && (s.at(at) == none || s.at(at) == '&')
	if value != "" {
		hasNone = all(value, letters) && stays(k.name, value)
	}
	if !hasNone {
		if cut := s.cutEnd(k, end); cut != none {
			return s.replace(at, cut, quote{})
		}
	}
	switch {
	case value == filtered:
		return end
	case end == at || stays(k.name, value):
		return none
	}
	return s.replace(at, end, quote{})
}

// prose filters the value after a key with no quotes and a colon. The text is often prose, for example
// "password: Required". So the key must end with a strong word, and the value must have 6 or more characters
// with a letter and a digit. A token must have 16, because a parser writes "unexpected token: name1".
func (s *fieldScan) prose(k *key, at int) int {
	isGoList := s.rules.forSDK() && s.at(at) == '['
	if s.isBlock(at) && !(isGoList && isHeaderName(k.name)) {
		if !s.isTextBlock(at) {
			return none
		}
		return s.replace(at, blockEnd(s.source, at), quote{})
	}
	if start, end := s.header(k.name, at); start != none {
		if cut := s.cutEnd(k, end); cut != none {
			end = cut
		}
		return s.replace(start, end, quote{})
	}
	// The port of a host has no space before it: "http://my-secret:8200/v1". With a space, the path is
	// the name of a setting: "/prod/db/password: x".
	isHost := (k.before == '/' || k.before == '@') && !spaces.has(s.at(at-1))
	if isHost || at < s.clear {
		return none
	}
	isStrong := s.rules.isStrong(k.name)
	if !isStrong && (!isPassword(k.name) || s.lastAt(at) == none) {
		return none
	}
	end := s.bareEnd(at, false)
	if login := s.loginEnd(k, at, end); login != none {
		return s.replace(at, login, quote{})
	}
	if !isStrong {
		return none
	}
	value := s.part(at, end)
	shortest := 6
	if endsWith(k.name, "token") {
		shortest = 16
	}
	isSecret := len(value) >= shortest && some(value, digits) && some(value, letters)
	if !isSecret && len(value) >= 16 {
		// No end of this value has a digit and a letter.
		s.clear = end
	}
	// A value with "[Filtered]" has no other secret, for example "token: password=[Filtered]".
	if last := strings.LastIndex(value, filtered); last >= 0 {
		s.clear = max(s.clear, at+last+1)
		return none
	}
	if !isSecret || stays(k.name, value) {
		return none
	}
	return s.replace(at, end, quote{})
}

// isTextBlock tells if a block after a colon has a text. `session: { id: 5 }` tells about a session, and
// `token: { value: "x" }` has a value.
func (s *fieldScan) isTextBlock(at int) bool {
	open := at + 1 + min(s.run(at+1, spaces), 64)
	size := s.run(open, fieldNameChars)
	end := open + size
	value := end + 1
	if s.at(value) == ' ' {
		value++
	}
	return quoteAt(s.source, open).exists() ||
		(size >= 1 && size <= 64 && s.at(end) == ':' && quoteAt(s.source, value).exists())
}

// loginEnd returns the end of the value of a login after ":" or "=>": "passwd: hunter@db.test". The value
// that goes to the index end can be a part of it. The result is none when the value is not a login.
func (s *fieldScan) loginEnd(k *key, at, end int) int {
	value := s.part(at, end)
	if all(value, letters) && stays(k.name, value) {
		return none
	}
	if cut := s.cutEnd(k, end); cut != none {
		return cut
	}
	last := s.lastAt(at)
	if last == none || last >= end || strings.Contains(value, filtered) {
		return none
	}
	if s.isHostAt(last+1) && !some(value, digits) {
		return last
	}
	return end
}

// cutEnd returns the end of a password that has more text after the index: "passwd: a,b=c@db.test". A
// password can have a "," or an "&", so it goes to the last "@" before white space. The host stays. If no
// host comes after the "@", the "@" is a part of the password.
func (s *fieldScan) cutEnd(k *key, end int) int {
	// A token has no "&", and the next parameter can have an "@": "token=x&email=ana@b.test".
	isParameter := s.at(end) == '&' && !isPassword(k.name)
	if k.secret != yes || isParameter {
		return none
	}
	last := s.lastAt(end)
	if last == none || s.isHostAt(last+1) {
		return last
	}
	return s.bareEnd(last+1, false)
}

// lastAt returns the index of the last "@" in the text at the index that has no white space.
func (s *fieldScan) lastAt(at int) int {
	if s.lastRun.start <= at && at < s.lastRun.end {
		if s.lastRun.at >= at {
			return s.lastRun.at
		}
		return none
	}
	last, index := none, at
scan:
	for ; index < s.len(); index++ {
		switch char := s.text[index]; {
		case spaces[char]:
			break scan
		case char == '<' && s.at(index+1) == '/':
			// The end of a tag: `<a>password=abc</a><b>ana@b.test</b>`.
			break scan
		case quotes[char] && !s.hasMore(index):
			// The end of a string: `"password=abc","ana@b.test"`.
			break scan
		case char == '@':
			last = index
		}
	}
	s.count(index - at)
	s.lastRun.start, s.lastRun.end, s.lastRun.at = at, index, last
	return last
}

// isHostAt tells if the name or the number of a host is at the index. A capital is a part of a password:
// "@jUh.RMs".
func (s *fieldScan) isHostAt(at int) bool {
	rest := s.text[min(at, s.len()):min(at+maxHost, s.len())]
	name := rest[:length(rest, hostNameChars)]
	// "@db.test|x" is a part of a password.
	after := s.at(at + len(name))
	return (after == none || hostEnds.has(after)) && isHost(strings.TrimRight(name, "."))
}

func isHeaderName(name string) bool {
	return isCookieName(name) || isKeyHeader(name) || endsWith(name, "authorization")
}

func isCookieName(name string) bool { return endsWith(name, "cookie") || endsWith(name, "cookies") }

func isKeyHeader(name string) bool { return endsWith(name, "x-api-key") || endsWith(name, "x_api_key") }

// header finds the secret of a header with a login, a cookie or a key. start is none when there is none. A
// value with no digit and fewer than 16 characters is prose, for example "Authorization: missing".
func (s *fieldScan) header(name string, at int) (start, end int) {
	// The names come first, so that the scan does not read a value in vain.
	if !isHeaderName(name) || at < s.headerClear {
		return none, none
	}
	if s.rules.forSDK() && s.at(at) == '[' && !s.isFilteredAt(at) {
		// The text of a map of net/http: `Cookie:[a=b] X-Api-Key:[k1]`.
		end := at + 1 + s.run(at+1, notListEnds)
		value := s.part(at+1, end)
		if strings.Contains(value, filtered) || (!strings.Contains(value, "=") && !s.isToken(at+1, end)) {
			return none, none
		}
		return at + 1, end
	}
	end = at + s.run(at, notHeaderEnds)
	if last := strings.LastIndex(s.part(at, end), filtered); last >= 0 {
		s.headerClear = at + last + 1
		return none, none
	}
	if isCookieName(name) {
		return s.cookies(at, end)
	}
	if isKeyHeader(name) {
		return s.token(at, end)
	}
	scheme := s.part(at, end)
	next := end + s.run(end, tabs)
	switch {
	case isScheme(scheme):
		return s.token(next, next+s.run(next, notHeaderEnds))
	case isOneOf(scheme, "digest", "hawk", "oauth", "signature", "aws4-hmac-sha256"):
		// The first parameter comes soon, so the scan reads the full line only when it filters the line.
		last := next + 4*maxShort
		mark := s.find(min(max(s.noEqual, next), last), last, signOrLine)
		if mark == none {
			s.noEqual = last
			return none, none
		}
		if s.at(mark) != '=' {
			return none, none
		}
		return next, next + s.run(next, notLineMarks)
	}
	return s.token(at, end)
}

// cookies finds the pairs of a cookie header. end is the end of the first pair.
func (s *fieldScan) cookies(at, end int) (start, last int) {
	last = end
	for s.at(last) == ';' {
		pair := last + 1 + s.run(last+1, blanks)
		pairEnd := pair + s.run(pair, notHeaderEnds)
		if !strings.Contains(s.part(pair, pairEnd), "=") {
			break
		}
		last = pairEnd
	}
	if last > end || strings.Contains(s.part(at, end), "=") {
		return at, last
	}
	return s.token(at, last)
}

func (s *fieldScan) token(start, end int) (int, int) {
	if s.isToken(start, end) {
		return start, end
	}
	return none, none
}

// isToken tells if the value of a header is not a word.
func (s *fieldScan) isToken(start, end int) bool {
	value := s.part(start, end)
	return !strings.Contains(value, filtered) && (len(value) >= 16 || some(value, digits))
}

// bareEnd returns the end of a value with no quotes. A mark such as "," or ")" is a part of the value only
// before more text. A "&", a "," or a ";" is not a part of it before the next `key=`.
func (s *fieldScan) bareEnd(start int, isParameter bool) int {
	index := start
scan:
	for index < s.len() {
		char := s.text[index]
		switch {
		case !bareStops[char]:
			index++
		case char == '[' && s.isFilteredAt(index):
			index += len(filtered)
		case char == '\\':
			next := index + s.slashes(index)
			after := s.at(next)
			if after == none || spaces.has(after) || quotes.has(after) {
				break scan
			}
			index = next
		case char == '<' || char == '>' || spaces[char] || !s.hasMore(index) || (char == '&' && isParameter) ||
			(pairMarks[char] && s.isNextKey(index+1)):
			break scan
		default:
			index++
		}
	}
	s.count(index - start)
	return index
}

// hasMore tells if a value can go on after the mark at this index.
func (s *fieldScan) hasMore(index int) bool { return moreChars.has(s.at(index + 1)) }

// isNextKey tells if a key and "=" start at this index.
func (s *fieldScan) isNextKey(index int) bool {
	rest := s.text[min(index, s.len()):min(index+65, s.len())]
	size := length(rest, nameChars)
	return size >= 1 && size <= 64 && s.at(index+size) == '='
}

// isBlock tells if an object or a list starts at the index, and not "[Filtered]".
func (s *fieldScan) isBlock(at int) bool { return jsonOpens.has(s.at(at)) && !s.isFilteredAt(at) }

func (s *fieldScan) isFilteredAt(at int) bool {
	return at < s.len() && strings.HasPrefix(s.text[at:], filtered)
}

// lastEnd returns the end of the value, or of a secret that starts in it and ends after it. In
// `password=\"secret="x"`, the first value has no end, and the quote that ends it starts the next secret.
func (s *fieldScan) lastEnd(start, end int) int {
	index := start
	for index <= end {
		at := s.find(index, end+2, signChars)
		// A sign after the value is a part of it only in `user[token]=x` and in `"token": "x"`.
		last := s.at(end)
		if at == none || at > end+1 || (at == end+1 && last != ']' && !quotes.has(last)) {
			break
		}
		mark, size := colon, 1
		if s.text[at] == '=' {
			mark = equal
			if s.at(at+1) == '>' {
				mark, size = arrow, 2
			}
		}
		index = at + size
		value := index + s.run(index, blanks)
		if value > end+3 {
			break
		}
		open := quoteAt(s.source, value)
		if !open.exists() && at < end {
			continue
		}
		if k, has := s.key(at, mark); !has || k.secret != yes {
			continue
		}
		if !open.exists() {
			if mark == equal {
				end = max(end, s.bareEnd(index, false))
			}
			continue
		}
		if s.closes(value, open) {
			continue
		}
		next := stringEnd(s.source, value+open.size(), open)
		if next == s.len() && value < end {
			next = nextQuote(s.source, value+open.size(), open)
			if next == s.len() {
				// Not the start of a string, for example the quote in "don't".
				continue
			}
		}
		end = max(end, next)
	}
	return end
}

// replace puts "[Filtered]" in place of the value. The quote goes around it, so that JSON text stays JSON
// text.
func (s *fieldScan) replace(start, end int, around quote) int {
	end = s.lastEnd(start, end)
	switch {
	case s.isOver():
		// run filters the rest of the text.
	case around.exists():
		s.edits.replace(start, end, around.String()+filtered+around.String())
	case s.part(start, end) != filtered:
		s.edits.replace(start, end, filtered)
	}
	return end
}

// isMessageValue tells if a value is a message or a rule of a validation, or a list of them.
func isMessageValue(value any) bool {
	switch value := value.(type) {
	case string:
		return isMessage(value) || isShortMessage(value)
	case []any:
		return len(value) > 0 && !slices.ContainsFunc(value, func(item any) bool { return !isMessageValue(item) })
	}
	return false
}

// firstValue returns the value before the next `key=` and before the marks of a sentence: "bcrypt" in
// "password_type=bcrypt,user=ana".
func firstValue(text string) string {
	for i := range len(text) {
		if !pairMarks[text[i]] {
			continue
		}
		size := length(text[i+1:], nameChars)
		if text[i] == '&' || (size > 0 && byteAt(text, i+1+size) == '=') {
			text = text[:i]
			break
		}
	}
	return trimEnd(text, valueMarks)
}

// isScheme tells if the word comes before the one token of an "Authorization" header.
func isScheme(word string) bool {
	return isOneOf(word, "basic", "bearer", "token", "apikey", "negotiate", "ntlm")
}

// isPlainValue tells if a value is never a secret: an empty text, an empty list or object, and true, false
// or null.
func isPlainValue(value string) bool {
	if isPlainText(value) {
		return true
	}
	inner, isObject := quotedIn(value, '{', '}')
	if !isObject {
		var isList bool
		if inner, isList = quotedIn(value, '[', ']'); !isList {
			return false
		}
	}
	return strings.TrimFunc(inner, unicode.IsSpace) == ""
}

// isPlainText tells if a text is empty, or is true, false or null. A tag, a query and a form have only
// texts.
func isPlainText(text string) bool { return text == "" || isOneOf(text, "true", "false", "null") }

// stays tells if a value with no quotes tells nothing: an empty value, a placeholder of a query or of a
// template, and a number of tokens.
func stays(key, value string) bool {
	word := strings.TrimSuffix(value, ".")
	if value == filtered || isOneOf(word, "none", "null", "nil", "undefined", "true", "false", "?") {
		return true
	}
	if name, has := strings.CutPrefix(value, ":"); has {
		// The name of a parameter in SQL, and not a password such as ":s3cretPass".
		return name != "" && all(name, lowerWord)
	}
	if name, has := strings.CutPrefix(value, "%"); has {
		return len(name) == 1 && all(name, wordOrDot)
	}
	if name, has := quotedIn(value, '{', '}'); has {
		return (areDigits(name) && len(name) < 3) || (name != "" && all(name, wordOrDot) && !some(name, digits))
	}
	if number, has := strings.CutPrefix(value, "$"); has {
		return areDigits(number) && len(number) < 3
	}
	return (endsWith(key, "tokens") || endsWith(key, "counts")) && areDigits(value)
}

// stringEnd returns the index of the quote that ends the string. The quote has the same number of
// backslashes as the quote at the start, and a quote in the string has more. A quote with fewer ends the
// string around this one. A string with no end goes to the end of the text.
func stringEnd(s source, start int, open quote) int { return findQuote(s, start, open, false) }

// nextQuote is stringEnd, but two quotes of SQL also end the string. They are often the end of one string
// and the start of the next one.
func nextQuote(s source, start int, open quote) int { return findQuote(s, start, open, true) }

func findQuote(s source, start int, open quote, isTwoEnd bool) int {
	if s.isOver() {
		return s.len()
	}
	index, end := start, s.len()
	for index < s.len() {
		slashes := 0
		if s.text[index] == '\\' {
			slashes = s.slashes(index)
		}
		at := index + slashes
		if s.at(at) == int(open.char) {
			if open.isSQL() && slashes == 0 && !isTwoEnd {
				// SQL writes a quote in a string two times.
				if s.at(at+1) == '\'' {
					index = at + 2
					continue
				}
				if s.forSDK && (strings.HasPrefix(s.text[at:], `'\''`) || strings.HasPrefix(s.text[at:], `'"'"'`)) {
					// A shell writes a quote in a string in this form.
					if s.text[at+1] == '\\' {
						index = at + len(`'\''`)
					} else {
						index = at + len(`'"'"'`)
					}
					continue
				}
			}
			if slashes%(2*open.size()) < open.size() {
				end = at - min(open.slashes, slashes)
				break
			}
		}
		index = at + 1
	}
	s.count(end - start)
	return end
}

// valueEnd returns the end of a secret in quotes. In `'it's x'`, a letter comes after the second quote, so
// that quote does not end the secret. The search for the next quote ends at two quotes, because
// `password='a'b` can be there again and again.
func valueEnd(s source, start int, open quote) int {
	end := stringEnd(s, start, open)
	for alnum.has(s.at(end+open.size())) && s.slashes(end) == open.slashes {
		next := nextQuote(s, end+open.size(), open)
		if next >= s.len() || (open.isSQL() && s.at(next+1) == '\'') {
			break
		}
		end = next
	}
	return end
}

// quoteEnd returns the index after the string that starts at the index with a quote, or with a quote and
// the backslashes before it.
func quoteEnd(s source, start int) int {
	open := quoteAt(s, start)
	if !open.exists() {
		return start + 1
	}
	first := start + open.size()
	end := valueEnd(s, first, open)
	if jsonOpens.has(s.at(first)) {
		// `\"{"a":"x"}\"`: the quotes in the value have no backslash.
		end = max(end, blockEnd(s, first))
	}
	return min(s.len(), end+open.size())
}

// blockEnd returns the index after the object or the list that starts at the index. A block with no end
// goes to the end of the text.
func blockEnd(s source, start int) int {
	depth := 0
	for index := start; index < s.len(); {
		char := s.text[index]
		switch {
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			if depth = max(0, depth-1); depth == 0 {
				s.count(index - start)
				return index + 1
			}
		case char == '\\' || quotes[char]:
			if open := quoteAt(s, index); open.exists() {
				index = stringEnd(s, index+open.size(), open) + open.size()
			} else {
				index += s.slashes(index)
			}
			continue
		}
		index++
	}
	s.count(s.len() - start)
	return s.len()
}

// filterTags filters the text of an XML element with a strong name: `<password>x</password>`.
func filterTags(text string, r rules) (string, bool) {
	s := newSource(text, r.forSDK())
	e := edits{text: text}
	index := 0
	for {
		found := s.find(index, len(text), lessMarks)
		if found == none {
			break
		}
		start := found + 1
		nameEnd := start + s.run(start, nameOrColon)
		tagEnd := nameEnd + s.run(nameEnd, notTagMarks)
		if s.isOver() {
			break
		}
		if nameEnd == start || s.at(tagEnd) != '>' {
			index = tagEnd
			continue
		}
		value := tagEnd + 1
		end := value + s.run(value, notLess)
		if s.isOver() {
			break
		}
		index = end
		name := s.part(start, nameEnd)
		rest, closes := strings.CutPrefix(from(text, end), "</"+name)
		closes = closes && (strings.HasPrefix(rest, ">") || strings.IndexFunc(rest, unicode.IsSpace) == 0)
		inner := s.part(value, end)
		if closes && inner != "" && inner != filtered && r.hasStrong(name) && r.isSecretPair(name, inner) {
			e.replace(value, end, filtered)
		}
	}
	if s.isOver() {
		// The rule did not read the text after this index.
		e.replace(index, len(text), filtered)
	}
	return e.finish()
}

// filterOptions filters the value of a command option with a sensitive name: `--password x`. The rule for
// `key=value` reads `--password=x`.
//
// A text about an option stays, for example "The --token option is required".
func filterOptions(text string, r rules) (string, bool) {
	s := newSource(text, r.forSDK())
	e := edits{text: text}
	index := 0
	for {
		found := strings.Index(from(text, index), "--")
		if found < 0 {
			break
		}
		s.count(found)
		start := index + found + 2
		end := start + s.run(start, nameOrColon)
		if s.isOver() {
			break
		}
		index = end
		name := s.part(start, index)
		// The byte before the option, or before its quote.
		before := s.at(start - 3)
		hasQuote := before == '"' || before == '\''
		if name == "" || (!hasQuote && nameChars.has(before)) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, ":") {
			continue
		}
		if rule := r.textRule(name); rule == no || rule == common {
			continue
		}
		if hasQuote && s.at(index) == '=' {
			// '--password=a b'
			end := stringEnd(s, index+1, quote{char: byte(before)})
			if s.isOver() {
				break
			}
			value := s.part(index+1, end)
			if value != "" && value != filtered && r.isSecretPair(name, value) {
				e.replace(index+1, end, filtered)
			}
			index = end
			continue
		}
		next := index
		if hasQuote && s.at(index) == before {
			next++
		}
		at := s.skipSpace(next)
		if at == next || s.at(at) == '-' {
			continue
		}
		open := quoteAt(s, at)
		value := at + open.size()
		if open.exists() {
			end = stringEnd(s, value, open)
		} else {
			end = at + s.run(at, notSpaces)
		}
		if s.isOver() {
			break
		}
		word := s.part(value, end)
		if r.isSource && ((open.exists() && next > index) || !alnum.has(byteAt(word, 0))) {
			// The next argument of a call.
			continue
		}
		if word != "" && word != filtered && (open.exists() || !isProse(word)) && r.isSecretPair(name, word) {
			e.replace(value, end, filtered)
			index = end
		}
	}
	if s.isOver() {
		// The rule did not read the text after this index.
		e.replace(index, len(text), filtered)
	}
	return e.finish()
}

var (
	punctuation = setOf("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
	// proseWords are the words of a sentence about an option.
	proseWords = []string{
		"a", "an", "and", "are", "argument", "as", "at", "by", "can", "cannot", "does", "flag", "for", "found",
		"has", "if", "in", "is", "must", "needs", "not", "of", "on", "option", "options", "or", "parameter",
		"requires", "the", "to", "value", "was", "when", "will", "with", "without",
	}
)

func isProse(word string) bool {
	word = trimEnd(word, punctuation)
	return word == "" || slices.Contains(proseWords, word)
}
