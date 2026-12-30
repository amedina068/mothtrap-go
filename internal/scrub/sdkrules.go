package scrub

import (
	"slices"
	"strings"
	"unicode"
)

// This file has the rules that only the SDKs have. The server does not have them. The Rust SDK has the same rules
// in src/scrub/sdk_rules.rs, and testdata/sdk-cases.json has the cases of the two.
//
// Each rule comes after the rules of the server for the same text, so it can only filter more. The rules are:
//
//   - A login with no scheme, before a host that is not a domain: "admin:hunter2@proxy:8080" and "//ana:x@proxy".
//   - A token in the place of the user: "https://TOKEN:x-oauth-basic@github.com" and "TOKEN@github.com/acme".
//   - A body that is one URL, and a percent-encoded secret in a query that is an object.
//   - A random text under the name "key" or "code" in the data of the app.
//   - In a source line, a text after the name of a secret: `Set("X-Api-Key", "abc123")`.

const (
	// shortestRandom is the length of the shortest random text.
	shortestRandom = 16
	// maxLoginHost is the number of bytes after an "@" that can tell about a host.
	maxLoginHost = 300
	// tokenMark is the password of a login that has a token in the place of the user.
	tokenMark = "x-oauth-basic"
	// maxHashes is the maximum number of "#" around a raw text of Rust.
	maxHashes = 16
	// encodedLevels is how many times a value of a query can be percent-encoded.
	encodedLevels = 3
)

var (
	credentialChars = setOf(alnumChars + "._~+/=|:-")
	valueChars      = setOf(alnumChars + "._~+/|:-")
	endMarks        = setOf(".:")
	fileChars       = setOf(digitChars + lowerChars)
	signs           = setOf(":=")
	commas          = setOf(",")
	quoteEnds       = setOf("\"'`<>")
	// linkEnds end the authority of a URL.
	linkEnds = setOf("/?#")
	// userNameChars are the characters of the name in name:password@host.
	userNameChars = setOf(alnumChars + "_.%+~]-").high()
	// noPasswordEnds before an "@" show code or a list, and not a password: "f(first:int,@second)".
	noPasswordEnds = setOf(",;([{")
	portEnds       = setOf("/,;)]}")
	serverChars    = setOf(alnumChars + "_.-")
	addressChars   = setOf(digitChars + "abcdefABCDEF:.")
	argumentChars  = setOf(alnumChars + "_.-$:[]")
	prefixChars    = setOf("rbfucRBFUC")
	hashes         = setOf("#")
)

// noUserNames are usual words before an address. Then only a port after the host shows that the text between them
// is a password. digits are also such a word: "10:30@office".
var noUserNames = []string{
	"mailto", "email", "mail", "correo", "to", "from", "cc", "bcc", "npm", "sip", "sips", "xmpp", "acct",
}

// secretNameWords are the words of the usual names of a secret. In `[]string{"password", "api_key"}`, the second
// text is such a name and not a password.
var secretNameWords = []string{
	"access", "account", "api", "apikey", "app", "auth", "authentication", "authorization", "bearer", "card", "client",
	"code", "confirm", "confirmation", "cookie", "cookies", "credential", "credentials", "credit", "csrf", "current",
	"cvc", "cvv", "db", "encryption", "hash", "header", "id", "jwt", "key", "keys", "license", "new", "number", "oauth",
	"old", "otp", "passcode", "passphrase", "passwd", "password", "passwords", "pin", "private", "proxy", "pwd",
	"recovery", "refresh", "remember", "reset", "secret", "secrets", "security", "session", "set", "sid", "sig",
	"signature", "signing", "ssn", "token", "tokens", "type", "user", "verification", "webhook", "x", "xsrf",
}

// ownRules applies the rules of this file to a text. full is the text before the rules of the server.
func (c *cleaner) ownRules(full string, found marks, r rules) {
	hasUserMark := func() bool { return strings.Contains(full, tokenMark) }
	if found.has(hasAt) {
		if found.has(hasColon) {
			c.apply(func(text string) (string, bool) { return filterTokenUsers(text, false, hasUserMark()) })
			c.apply(filterBareLogins)
		}
		c.apply(filterTokensBeforeHosts)
	}
	if found.has(hasPercent) && (strings.Contains(c.text, "%40") || strings.Contains(c.text, "%2540")) {
		c.apply(func(text string) (string, bool) { return filterTokenUsers(text, true, hasUserMark()) })
	}
	switch {
	case r.isSource:
		c.apply(func(text string) (string, bool) { return filterArguments(text, r) })
	case !r.isInput && found.has(hasSign) && found.has(hasKeyName):
		c.apply(func(text string) (string, bool) { return filterRandomKeys(text, r) })
	}
}

// isRandom tells if a text is one random word, for example "Zq7Rk2Lm9Xp4Vt8B" or a hash with 32 or more
// characters. The word can have the marks of a credential: "4/0AX4XfWhzq9XkT2mVbR7". A UUID, the name of a type
// and the name of a file are not random.
func isRandom(text string) bool {
	if len(text) < shortestRandom || !all(text, credentialChars) {
		return false
	}
	if isTokenLike(text) || isRandomWord(text) {
		return true
	}
	if isUUID(text) || isFileName(text) {
		return false
	}
	if strings.HasSuffix(text, "=") {
		// Only Base64 ends with "=". There, "+" and "/" are characters of the word.
		text = strings.NewReplacer("+", "", "/", "").Replace(text)
	}
	for part := range split(text, notAlnum) {
		if isRandomWord(part) {
			return true
		}
	}
	return false
}

// isRandomWord tells if a word has a small letter, a capital and a digit in no order.
func isRandomWord(text string) bool {
	return len(text) >= shortestRandom && all(text, pathChars) && some(text, lowers) && some(text, uppers) &&
		some(text, digits) && isLongToken(text)
}

// isFileName tells if a text ends with the extension of a file: "uploads/aB3dE5fG7hJ9kL2mN4.jpg".
func isFileName(text string) bool {
	end := lastPart(text, dot)
	return len(end) < len(text) && len(end) >= 1 && len(end) <= 5 && all(end, fileChars) && some(end, lowers)
}

// isRandomName tells if a key can have a random text that is a secret: "key" and "code" in the data of the app.
// There, most values are usual, for example "cart:42".
func (r rules) isRandomName(key, parent string) bool {
	return r.forSDK() && !r.isInput && isCodeOrKey(key) && defaultRule(key, parent) == common &&
		!slices.Contains(r.allowed, exactKey(key))
}

// isRandomValue tells if a value has a random text at any depth.
func isRandomValue(value any) bool {
	value = known(value)
	if text, isText := value.(string); isText {
		return isRandom(text)
	}
	if items, isList := value.([]any); isList {
		return slices.ContainsFunc(items, isRandomValue)
	}
	values := objectOf(value)
	return values != nil && !values.all(func(value any) bool { return !isRandomValue(value) })
}

// filterRandomKeys filters a random text after "key" or "code" in a text: `key=x`, `"key":"x"` and
// `"key":{"a":"x"}`. The quotes can have backslashes. In "key: x", the name is most times prose.
func filterRandomKeys(text string, r rules) (string, bool) {
	s := newSource(text, true)
	e := edits{text: text}
	index := 0
	// No text before this index is in an object with a random text.
	clean := 0
	for {
		at := s.find(index, s.len(), signs)
		if at == none || s.isOver() {
			break
		}
		name, around := s.nameBefore(index, at)
		index = at + 1
		start := index
		if around.exists() {
			start = s.skipSpace(index)
		}
		if name == "" || (text[at] == ':' && !around.exists()) {
			continue
		}
		// If a rule of the server filtered the name with the value before it, the name is not known.
		if name != filtered && !r.isRandomName(name, "") {
			continue
		}
		open := quoteAt(s, start)
		end, new := start, filtered
		isRandomText := false
		switch {
		case open.exists():
			start += open.size()
			end = stringEnd(s, start, open)
			isRandomText = isRandom(withoutSlashes(s.part(start, end)))
		case around.exists() && jsonOpens.has(s.at(start)):
			if start < clean || strings.HasPrefix(text[start:], filtered) {
				continue
			}
			end = blockEnd(s, start)
			isRandomText = s.hasRandom(start, end)
			new = around.String() + filtered + around.String()
			clean = end
		default:
			// The value ends at the next "=", so no part of the text is in two values. Base64 text ends with "=".
			end += s.run(start, valueChars)
			end += s.run(end, equalSigns)
			end = start + len(trimEnd(text[start:end], endMarks))
			isRandomText = isRandom(text[start:end])
		}
		if s.isOver() {
			break
		}
		if isRandomText {
			e.replace(start, end, new)
			index = max(index, end)
		}
	}
	if s.isOver() {
		// The rule did not read the text after this index.
		e.replace(index, len(text), filtered)
	}
	return e.finish()
}

// nameBefore returns the name before a sign, and its quote. It does not read the text before the start.
func (s source) nameBefore(start, sign int) (name string, around quote) {
	end := sign - s.back(start, sign, spaces)
	if char := s.at(end - 1); end > start && quotes.has(char) {
		last := end - 1 - s.back(start, end-1, slashChars)
		first := last - s.back(start, last, nameChars)
		if first <= start || s.at(first-1) != char {
			return "", quote{}
		}
		return s.part(first, last), quote{char: byte(char), slashes: end - 1 - last}
	}
	if end != sign {
		// In "key = x", the text is most times prose or code.
		return "", quote{}
	}
	return s.part(end-s.back(start, end, nameChars), end), quote{}
}

// hasRandom tells if an object or a list in a text has a random text.
func (s source) hasRandom(start, end int) bool {
	for index := start; index < end && !s.isOver(); {
		if open := quoteAt(s, index); open.exists() {
			first := index + open.size()
			last := min(stringEnd(s, first, open), end)
			if isRandom(withoutSlashes(s.part(first, last))) {
				return true
			}
			index = last + open.size()
			continue
		}
		size := s.run(index, credentialChars)
		if isRandom(s.text[index:min(index+size, end)]) {
			return true
		}
		index += max(size, 1)
	}
	return false
}

// withoutSlashes removes the backslashes before each "/". JSON text can have them.
func withoutSlashes(text string) string {
	if !strings.Contains(text, `\/`) {
		return text
	}
	var out strings.Builder
	for index := 0; index < len(text); {
		size := length(text[index:], slashChars)
		if byteAt(text, index+size) != '/' {
			out.WriteString(text[index : index+size])
		}
		index += size
		if index < len(text) {
			out.WriteByte(text[index])
			index++
		}
	}
	return out.String()
}

// filterTokenUsers filters the user of a URL when it is a token. The rules of the server already filtered the
// password, or the password is empty. isMarked tells that a login of the text had the password tokenMark.
func filterTokenUsers(text string, isEncoded, isMarked bool) (string, bool) {
	e := edits{text: text}
	index := 0
	for {
		scheme, start := urlStart(text, index, isEncoded)
		if scheme == none {
			break
		}
		l := readLogin(text, start, isEncoded)
		index = min(max(l.end, start), len(text))
		if l.at == none || l.colon == none || l.colon >= l.at || l.colon == start {
			continue
		}
		password := text[l.password:l.at]
		if (password == filtered && isMarked) || ((password == filtered || password == "") && isRandom(text[start:l.colon])) {
			e.replace(start, l.at, filtered)
		}
	}
	return e.finish()
}

// filterTokensBeforeHosts filters a random text before a host with a path or a port: "TOKEN@github.com/acme". The
// "/" or the ":" shows that the text is not an email address.
func filterTokensBeforeHosts(text string) (string, bool) {
	e := edits{text: text}
	for index := 0; ; {
		found := strings.IndexByte(text[index:], '@')
		if found < 0 {
			break
		}
		at := index + found
		start := index + len(trimEnd(text[index:at], pathChars))
		index = at + 1
		if at-start < shortestRandom || mailChars.has(byteAt(text, start-1)) {
			continue
		}
		host := length(text[index:], hostChars)
		next := byteAt(text, index+host)
		if host > 0 && (next == '/' || next == ':') && isRandom(text[start:at]) {
			e.replace(start, at, filtered)
		}
	}
	return e.finish()
}

// filterBareLogins filters the password of a login with no scheme that the rules of the server do not find:
// "//ana:hunter2@proxy" and "ana:x9@db:5432". The host has no dot, is an IP address, or has a port after it.
func filterBareLogins(text string) (string, bool) {
	e := edits{text: text}
	endsWord := func(char rune) bool {
		return unicode.IsSpace(char) || (char < unicode.MaxASCII && quoteEnds[byte(char)])
	}
	for start := 0; start < len(text); {
		size := strings.IndexFunc(text[start:], endsWord)
		if size < 0 {
			size = len(text) - start
		}
		bareLogins(&e, start, text[start:start+size])
		start += size + 1
		for start < len(text) && !isBorder(text, start) {
			start++
		}
	}
	return e.finish()
}

// bareLogins filters the logins of one word. offset is the index of the word in the text.
func bareLogins(e *edits, offset int, word string) {
	start := 0
	// end is the index after the last "@" of a password that has an "@".
	end := 0
	for {
		found := strings.IndexByte(word[start:], '@')
		if found < 0 {
			return
		}
		before := word[start : start+found]
		first := start
		start += found + 1
		if end < start {
			end = start
			for size := restLength(word[end:]); size > 0; size = restLength(word[end:]) {
				end += size
			}
		}
		if isDigest(word[start:]) {
			continue
		}
		size := loginLength(before, word[end:min(end+maxLoginHost, len(word))])
		login := before[len(before)-size:]
		name, password, _ := strings.Cut(login, ":")
		if size == 0 || strings.Contains(login, filtered) || (password == "" && !isRandom(name)) {
			continue
		}
		at := first + len(before) - size
		if name != "" && !isOneOf(password, "", "x", tokenMark) {
			at += len(name) + 1
		}
		e.replace(offset+at, offset+end-1, filtered)
		start = end
	}
}

// restLength returns the length of the rest of a password that has an "@", with its last "@". It is 0 when the
// text is a host.
func restLength(text string) int {
	stop := length(text, loginStops.not())
	if byteAt(text, stop) == '@' {
		return stop + 1
	}
	if byteAt(text, stop) != ':' && byteAt(text, stop) != '[' {
		return 0
	}
	// Here, the text has a ":" or a "[" before each other mark.
	if at := stop + length(text[stop:], linkStops.not()); byteAt(text, at) == '@' {
		return at + 1
	}
	if isPasswordColon(text, stop) {
		if found := strings.IndexByte(text[stop:], '@'); found >= 0 {
			return stop + found + 1
		}
	}
	return 0
}

var (
	loginStops = setOf("/?#@:[")
	linkStops  = setOf("/?#@")
)

// isPasswordColon tells if a password can start after the ":" at the index. It is not the ":" of a port or of a
// scheme.
func isPasswordColon(text string, index int) bool {
	if byteAt(text, index) != ':' {
		return false
	}
	rest := text[index+1:]
	port := length(rest, digits)
	if port >= 1 && port <= maxPortDigits {
		if portEnds.has(byteAt(rest, port+length(rest[port:], slashChars))) {
			return false
		}
	}
	return !startsURL(rest, 0, false)
}

// loginLength returns the length of the login before an "@", or 0. after starts with the host.
func loginLength(before, after string) int {
	isServer := isServer(after)
	isFull := isFullHost(after)
	if !isServer && strings.HasSuffix(before, ":") {
		// The rules of the server do not read a password that ends with ":".
		isServer = isFull
	}
	if !isServer && (strings.HasSuffix(before, "[") || strings.HasSuffix(before, "(") || strings.HasSuffix(before, "/")) {
		// The "@" of an XPath: "//ns:item[@id=1]" and "//ns:item/@id".
		return 0
	}
	last := lastPart(before, linkEnds)
	if strings.Contains(last, ":") {
		// "//name:password"
		if link, has := strings.CutSuffix(before[:len(before)-len(last)], "/"); has {
			if strings.HasSuffix(trimEnd(link, slashChars), "/") {
				return len(last)
			}
		}
	}
	if start := linkStart(before); start != none && !isFull {
		// The password has a mark of linkEnds.
		return len(before) - start
	}
	if !isServer {
		return 0
	}
	hasPort := portLength(after, length(after, serverChars)) > 0
	isCode := noPasswordEnds.has(byteAt(before, len(before)-1))
	for index := len(before) - len(last); index < len(before); {
		size := length(before[index:], userNameChars)
		end := index + size
		next := byteAt(before, end+1)
		if size > 0 && before[min(end, len(before)-1)] == ':' && next != none && next != '\\' {
			name := before[index:end]
			if hasPort || (!isCode && !areDigits(name) && !isOneOf(name, noUserNames...)) {
				return len(before) - index
			}
		}
		index = end + 1
	}
	return 0
}

// linkStart returns the index after the "//" of the first "//name:password", or none.
func linkStart(text string) int {
	for index := 0; index < len(text); index++ {
		if text[index] != '/' || byteAt(text, index-1) == '/' {
			continue
		}
		second := index + 1 + length(text[index+1:], slashChars)
		if byteAt(text, second) != '/' {
			continue
		}
		start := second + 1
		colon := start + length(text[start:], loginStops.not())
		if isPasswordColon(text, colon) && colon+1 < len(text) {
			return start
		}
		index = second
	}
	return none
}

// isServer tells if the text starts with a host that shows a login before it: an IP address, "localhost", or a
// name with a port.
func isServer(text string) bool {
	if inner, has := strings.CutPrefix(text, "["); has {
		size := length(inner, addressChars)
		return strings.Contains(inner[:size], ":") && byteAt(inner, size) == ']'
	}
	if strings.Contains(text[:length(text, addressChars)], "::") {
		return true
	}
	size := length(text, serverChars)
	name := text[:size]
	host := strings.TrimSuffix(name, ".")
	if isSame(host, "localhost") || (strings.Count(host, ".") == 3 && isHost(host) && !isDomain(host)) {
		return true
	}
	port := portLength(text, size)
	return !isVersionName(name) && !all(name, numberChars) && port > 0 && port <= maxPortDigits &&
		!wordChars.has(byteAt(text, size+1+port))
}

// portLength returns the number of digits of the port after a host that ends at the index.
func portLength(text string, index int) int {
	if index == 0 || byteAt(text, index) != ':' {
		return 0
	}
	return length(text[index+1:], digits)
}

// isFullHost tells if the text starts with a domain with no port. The text before its "@" can be the name of an
// email address.
func isFullHost(text string) bool {
	size := domainLength(text)
	return size > 0 && portLength(text, size) == 0
}

// isVersionName tells if the name starts with a version, for example "1.0.0" in "utils@1.0.0:12". A version is
// not a host.
func isVersionName(name string) bool {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "v"), "V")
	size, count := 0, 0
	for {
		number := length(name[size:], digits)
		if number == 0 {
			return false
		}
		size += number
		if count++; byteAt(name, size) != '.' || !digits.has(byteAt(name, size+1)) {
			break
		}
		size++
	}
	if byteAt(name, size) == '.' {
		size += 1 + length(name[size+1:], letters)
	}
	next := byteAt(name, size)
	return count > 1 && next != '.' && !wordChars.has(next)
}

// isDigest tells if the text after an "@" is the digest of an image: "nginx:1.25@sha256:abcdef".
func isDigest(text string) bool {
	rest, has := strings.CutPrefix(text, "sha")
	size := length(rest, digits)
	return has && size > 0 && byteAt(rest, size) == ':'
}

// filterArguments filters a text in quotes after the name of a secret in a source line:
// `slog.Error("failed", "api_token", "abc123")` and `req.Header.Set("X-Api-Key", "abc123")`. The name is a text in
// quotes, and a comma is between the two. The quotes stay.
func filterArguments(text string, r rules) (string, bool) {
	// The name is a name in the data of the app. There, "key" and "code" are usual names.
	r.isInput = false
	s := newSource(text, true)
	e := edits{text: text}
	index := 0
	for {
		comma := s.find(index, s.len(), commas)
		if comma == none || s.isOver() {
			break
		}
		name := s.argumentBefore(index, comma)
		index = comma + 1
		if name == "" || !r.hasArgument(name) {
			continue
		}
		start, end, isKey := s.argumentAfter(index)
		if s.isOver() {
			break
		}
		if start == none {
			continue
		}
		isSecret, isValue := false, false
		if !isKey {
			isSecret, isValue = r.argument(name, s.part(start, end))
		}
		if isSecret {
			e.replace(start, end, filtered)
		}
		// A long text is not a name, so the rule does not read it again.
		if isSecret || isValue || end-start > maxParent {
			index = end
		}
	}
	if s.isOver() {
		e.replace(index, len(text), filtered)
	}
	return e.finish()
}

// argumentBefore returns the text in quotes before a comma when it is one word. It is empty when there is no such
// text. A sentence is not a name.
func (s source) argumentBefore(start, comma int) string {
	end := comma - s.back(start, comma, spaces) - 1
	char := s.at(end)
	if end <= start || !quotes.has(char) {
		return ""
	}
	end -= s.back(start, end, slashChars)
	first := end - s.back(start, end, argumentChars)
	if first <= start || s.at(first-1) != char {
		return ""
	}
	return s.part(first, end)
}

// argumentAfter returns the start and the end of the text in the quotes at the index. The start is none when no
// quote is there. Go has raw texts in backticks, and Rust has b"x", r"x" and r#"x"#. isKey tells that a ":" or a
// "=>" follows, so the text is a key or the end of a list: `"type": "password", "label": "x"`.
func (s source) argumentAfter(index int) (start, end int, isKey bool) {
	start = s.skipSpace(index)
	if s.at(start) == '&' {
		start++
	}
	prefix := s.run(start, prefixChars)
	hashCount := s.run(start+prefix, hashes)
	isRaw := hashCount > 0 || strings.ContainsAny(s.part(start, start+prefix), "rR")
	start += prefix + hashCount
	open := quoteAt(s, start)
	if !open.exists() || prefix > 2 || hashCount > maxHashes {
		return none, none, false
	}
	start += open.size()
	if isRaw || open.char == '`' {
		size := strings.Index(s.text[start:], string(rune(open.char))+strings.Repeat("#", hashCount))
		if size < 0 {
			size = s.len() - start
		}
		s.count(size)
		end = start + size
	} else {
		end = stringEnd(s, start, open)
	}
	next := s.skipSpace(end + open.size() + hashCount)
	return start, end, s.at(next) == ':' || (s.at(next) == '=' && s.at(next+1) == '>')
}

// hasArgument tells if the text after this name in a source line can be a secret.
func (r rules) hasArgument(name string) bool {
	return r.textRule(name) != no || r.isRandomName(name, "")
}

// argument tells if a text after a name in a source line is a secret. hasArgument is true for the name. isValue is
// false when the text can itself be the name of the next text.
func (r rules) argument(name, value string) (isSecret, isValue bool) {
	rule := r.textRule(name)
	scheme, token, _ := strings.Cut(value, " ")
	switch {
	case rule == no:
		return isRandom(value), false
	case rule == unclear && !factsOf(name, "", false).isSecretText(value):
		return false, true
	case r.isNameOfSecret(value):
		return false, false
	case value == "" || value == filtered || (isPlainText(value) && !r.hasAppWord(name)):
		return false, true
	case len(scheme) < len(value) && isScheme(scheme) && (token == "" || token == filtered):
		// `"Authorization", "Bearer "+token`
		return false, true
	}
	return true, true
}

// isNameOfSecret tells if a text is the usual name of a secret, for example "X-Api-Key". Each of its words is in
// secretNameWords, so "mysecret" is not such a name.
func (r rules) isNameOfSecret(text string) bool {
	if len(text) > maxParent || some(text, digits) || r.rule(text, "") == no {
		return false
	}
	for word := range split(splitKey(text, true), notLowers) {
		if word != "" && !slices.Contains(secretNameWords, word) {
			return false
		}
	}
	return true
}

// isURL tells if the full text is one URL.
func isURL(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" || !letters[text[0]] || hasSpace(text) {
		return false
	}
	rest, has := strings.CutPrefix(text[length(text, schemeChars):], "://")
	return has && rest != ""
}

// urlBody applies the rules of a URL to a body that is one URL, for example "https://a.test/callback?code=x".
func (r rules) urlBody(body string) (string, bool) {
	if !r.forSDK() || !isURL(body) {
		return body, false
	}
	url := strings.TrimSpace(body)
	clean, changed := r.url(url, "")
	if !changed {
		return body, false
	}
	before, after, _ := strings.Cut(body, url)
	return before + clean + after, true
}

// encodedFields filters each value of a query that is an object, when the value has a percent-encoded secret:
// "Bearer%20abc.def-123456".
func (r rules) encodedFields(value any) any {
	if !r.forSDK() {
		return value
	}
	if items, isList := value.([]any); isList {
		for i, item := range items {
			items[i] = r.encodedFields(item)
		}
		return items
	}
	if values := objectOf(value); values != nil {
		values.each(func(_ string, value any) any { return r.encodedFields(value) })
		return value
	}
	text, isText := value.(string)
	if !isText || !strings.ContainsAny(text, "%+") {
		return value
	}
	clean, _ := r.read(text, func() (string, bool) {
		decoded := text
		for range encodedLevels {
			next := decodeForm(decoded)
			if next == decoded {
				break
			}
			decoded = next
			if _, isSecret := r.ofInput().text(decoded, ""); isSecret {
				return filtered, true
			}
		}
		return text, false
	})
	return clean
}
