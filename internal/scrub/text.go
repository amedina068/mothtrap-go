package scrub

import (
	"encoding/base64"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file has the rules for the values of a text: the known forms of a token, a private key, an
// email address and the password of a URL.
//
// The text comes from unknown people. So each rule reads a character a fixed number of times, and the
// loop of a rule never reads a text again after a match that it did not use.

// space is the white space of Unicode for a class of a regular expression. `\s` has only the ASCII
// characters, with no vertical tab.
const space = `\s\v\x{85}\p{Z}`

var (
	// userInfo is the password in the user info of a URL: scheme://user:password@host. In JSON text,
	// each "/" can have backslashes before it.
	userInfo = pattern(`(?i)\b([a-z][a-z0-9+.\-]*:\\*/\\*/[^` + space + `/:@]*):[^` + space + `/@]+@`)
	// webToken is a JSON Web Token: two base64url parts that start with `{"`, and a signature.
	webToken = pattern(`\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*`)
	// bearerToken is "Bearer" and a token of 8 or more characters.
	bearerToken = pattern(`(?i)\b(bearer)[` + space + `]+([A-Za-z0-9._~+/=|\-]{8,})`)
	// basicLogin is "Basic" and base64 text.
	basicLogin = pattern(`(?i)\b(basic[` + space + `]+)([A-Za-z0-9+/]{2,}={0,2})`)
	// passwordHash is the hash of a password: bcrypt and Argon2.
	passwordHash = pattern(`\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{22,}|\$argon2(?:id|i|d)\$[A-Za-z0-9=,$./+]+`)
	// knownToken has the tokens with a fixed start. hasTokenHint has the same starts.
	knownToken = pattern(`\b(?:(?:mt|rb)[sp]_[0-9a-f]{32}\b` +
		`|(?:AKIA|ASIA)[A-Z0-9]{16}\b` +
		`|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}` +
		`|whsec_[A-Za-z0-9+/=]{16,}` +
		`|gh[pousr]_[A-Za-z0-9]{36,}` +
		`|github_pat_[A-Za-z0-9_]{22,}` +
		`|glpat-[A-Za-z0-9_\-]{20,}` +
		`|xox[abeoprs]-[A-Za-z0-9\-]{10,}` +
		`|xapp-[0-9]-[A-Za-z0-9\-]{10,}` +
		`|sk-(?:(?:proj|ant|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})` +
		`|AIza[0-9A-Za-z_\-]{35}` +
		// The key of a web framework, with 32 or 16 bytes.
		`|base64:(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==))`)
	// botToken is the token of a Telegram bot.
	botToken = pattern(`\b[0-9]{8,12}:AA[A-Za-z0-9_\-]{33}`)
	// keyBegin is the start line of a private key in PEM form.
	keyBegin = pattern(`-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----`)
	// keyLine is the line after the body of a private key.
	keyLine = pattern(`-----(?:END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|BEGIN )`)
	// keyBody is the start of the body of a private key with no END line. The lines of an encrypted
	// key and of a PGP key can come before the body, for example "DEK-Info: AES-256-CBC,0A1B". The
	// last part is a body that a limit cut after some characters. "InvalidKeyException:" is the start
	// of a message.
	keyBody = pattern(`^(?:[` + space + `:;,"'` + "`" + `+>|*#]|\\+[nr])*(?:` +
		`(?:` + keyHeader + `(?s:.*?))?[A-Za-z0-9+/=]{16,}(?:[^A-Za-z0-9+/=:]|$)` +
		`|(?:` + keyHeader + `(?s:.*)(?:[\n\r]|\\+[nr]))?[A-Za-z0-9+/=]+(?:\.\.\.|…)$)`)
)

const keyHeader = `(?i:proc-type|dek-info|version|comment|hash|charset|messageid):`

var (
	bearerMarks = setOf(digitChars + "._~+/=|-")
	base64Chars = setOf(alnumChars + "+/=")
)

// marks are the characters of a text. Most rules need one of the characters, so the scrubber does not
// run a rule on a text that cannot match.
type marks uint32

const (
	hasAt marks = 1 << iota
	hasSign
	hasColon
	hasDollar
	hasJoin
	hasTag
	hasPercent
	hasSlash
	hasDot
	// hasFold tells about a character that is not ASCII and is an "s" or a "k" for a regular
	// expression with no case.
	hasFold
	// The words that the match of a rule needs.
	hasBasic
	hasBearer
	hasHook
	hasTelegram
	hasServices
	hasQueryHook
	// hasKeyName tells about "key" or "code".
	hasKeyName
	// startsMark tells that a word of markWords can start at the byte.
	startsMark
)

// markWords are the words of a mark by their first byte. The case is not important.
var markWords = [256][]struct {
	word string
	mark marks
}{
	'b': {{"basic", hasBasic}, {"bearer", hasBearer}},
	'h': {{"hook", hasHook}},
	't': {{"telegram.org", hasTelegram}},
	'/': {{"/services", hasServices}},
	'g': {{"googleapis", hasQueryHook}},
	'l': {{"logic.azure", hasQueryHook}},
	'a': {{"appsplatform", hasQueryHook}},
	'p': {{"powerplatform", hasQueryHook}},
	'k': {{"key", hasKeyName}},
	'c': {{"code", hasKeyName}},
}

var markTable = func() *[256]marks {
	table := &[256]marks{
		'@': hasAt, '=': hasSign, ':': hasSign | hasColon, '$': hasDollar, '-': hasJoin, '_': hasJoin,
		'<': hasTag, '%': hasPercent, '/': hasSlash, '.': hasDot,
	}
	// The first bytes of the long "s" and of the Kelvin sign.
	table[0xC5], table[0xE2] = hasFold, hasFold
	for char, words := range markWords {
		if len(words) > 0 {
			table[char] |= startsMark
			if isLower(byte(char)) {
				table[char-0x20] |= startsMark
			}
		}
	}
	return table
}()

func marksOf(text string) marks {
	var found marks
	for i := range len(text) {
		mark := markTable[text[i]]
		found |= mark
		if mark&startsMark != 0 {
			char := text[i]
			if isUpper(char) {
				char += 0x20
			}
			for _, start := range markWords[char] {
				if startsWith(text[i:], start.word) {
					found |= start.mark
				}
			}
		}
	}
	return found
}

func (m marks) has(mark marks) bool { return m&mark != 0 }

// A cleaner applies one rule after another to a text.
type cleaner struct {
	text    string
	changed bool
}

func (c *cleaner) apply(rule func(string) (string, bool)) {
	if text, changed := rule(c.text); changed {
		c.text, c.changed = text, true
	}
}

// filterText applies all the rules for a text: the rules for the values, the rules for a key with a
// value, the rule for email addresses and the rule for cards. parent is the key that has the text.
func filterText(text, parent string, r rules) (string, bool) {
	found := marksOf(text)
	c := cleaner{text: text}
	if hasWebhookHint(text, found) {
		c.apply(filterWebhookPaths)
	}
	if hasQueryHint(text, found) {
		c.apply(filterWebhookQueries)
	}
	hasAddress := found.has(hasAt) && found.has(hasColon)
	hasEncodedAddress := found.has(hasPercent) &&
		(strings.Contains(c.text, "%40") || strings.Contains(c.text, "%2540"))
	if hasAddress {
		c.apply(func(text string) (string, bool) { return filterURLLogins(text, false) })
	}
	if hasEncodedAddress {
		c.apply(func(text string) (string, bool) { return filterURLLogins(text, true) })
	}
	if hasAddress && found.has(hasSlash) {
		c.apply(filterUserInfo)
	}
	c.tokens(found)
	if found.has(hasJoin) && strings.Contains(c.text, "PRIVATE KEY") {
		c.apply(filterPrivateKeys)
	}
	if found.has(hasSign) {
		c.apply(func(text string) (string, bool) { return filterFields(text, parent, 0, r) })
	}
	if found.has(hasTag) && strings.Contains(c.text, "</") {
		c.apply(func(text string) (string, bool) { return filterTags(text, r) })
	}
	if found.has(hasBasic) || hasFoldedLetter(c.text, found) {
		c.apply(filterBasicLogins)
	}
	if found.has(hasJoin) && strings.Contains(c.text, "--") {
		c.apply(func(text string) (string, bool) { return filterOptions(text, r) })
	}
	if hasAddress {
		c.apply(filterHostLogins)
	}
	if hasEncodedAddress {
		c.apply(filterEncodedHostLogins)
	}
	if r.forSDK() {
		c.ownRules(text, found, r)
	}
	if !r.hasEmails {
		c.apply(filterEmails)
	}
	if !r.isID {
		isPhone := len(c.text) >= phoneDigits && isPhoneID(parent)
		c.apply(func(text string) (string, bool) { return filterCards(text, isPhone, r.ofUser) })
	}
	return c.text, c.changed
}

// tokens applies the rules for the known forms of a token.
func (c *cleaner) tokens(found marks) {
	if found.has(hasColon) && strings.Contains(c.text, ":AA") {
		c.apply(func(text string) (string, bool) { return replaceAll(botToken(), text, filtered) })
	}
	if strings.Contains(c.text, "eyJ") {
		c.apply(func(text string) (string, bool) { return replaceAll(webToken(), text, filtered) })
	}
	if hasTokenHint(c.text) {
		c.apply(func(text string) (string, bool) { return replaceAll(knownToken(), text, filtered) })
	}
	if found.has(hasBearer) {
		c.apply(filterBearerTokens)
	}
	if found.has(hasDollar) && (strings.Contains(c.text, "$2") || strings.Contains(c.text, "$argon2")) {
		c.apply(func(text string) (string, bool) { return replaceAll(passwordHash(), text, filtered) })
	}
}

// hasTokenHint tells if the text has the start of a token of knownToken. This check is much faster than
// the search for a match.
func hasTokenHint(text string) bool {
	for i := range len(text) {
		switch text[i] {
		case '_':
			before := text[:i]
			if len(before) < 3 {
				continue
			}
			switch before[len(before)-3:] {
			case "mts", "mtp", "rbs", "rbp", "ghp", "gho", "ghu", "ghs", "ghr", "sec", "ive", "est", "pat":
				if len(before) == 3 || strings.HasSuffix(before, "whsec") || strings.HasSuffix(before, "k_live") ||
					strings.HasSuffix(before, "k_test") || strings.HasSuffix(before, "github_pat") ||
					!wordChars[before[len(before)-4]] {
					return true
				}
			}
		case '-':
			before := text[:i]
			if strings.HasSuffix(before, "sk") || strings.HasSuffix(before, "glpat") ||
				strings.HasSuffix(before, "xapp") || (len(before) > 3 && before[len(before)-4:len(before)-1] == "xox") {
				return true
			}
		case 'A':
			rest := text[i:]
			if strings.HasPrefix(rest, "AKIA") || strings.HasPrefix(rest, "ASIA") || strings.HasPrefix(rest, "AIza") {
				return true
			}
		case ':':
			if strings.HasSuffix(text[:i], "base64") {
				return true
			}
		}
	}
	return false
}

// A matcher is the part of a regular expression that replaceAll needs.
type matcher interface {
	FindAllStringSubmatchIndex(text string, n int) [][]int
}

// replaceAll puts the new text in place of each match.
func replaceAll(expression matcher, text, new string) (string, bool) {
	return replaceEach(expression, text, func([]int) string { return new })
}

// replaceEach calls the function with the indexes of the groups of each match.
func replaceEach(expression matcher, text string, new func(match []int) string) (string, bool) {
	e := edits{text: text}
	for _, match := range expression.FindAllStringSubmatchIndex(text, -1) {
		e.replace(match[0], match[1], new(match))
	}
	return e.finish()
}

func filterUserInfo(text string) (string, bool) {
	return replaceEach(userInfo(), text, func(match []int) string {
		return text[match[2]:match[3]] + ":" + filtered + "@"
	})
}

// filterBearerTokens keeps a token with no digit and no symbol, for example "Bearer authentication".
func filterBearerTokens(text string) (string, bool) {
	return replaceEach(bearerToken(), text, func(match []int) string {
		if some(text[match[4]:match[5]], bearerMarks) {
			return text[match[2]:match[3]] + " " + filtered
		}
		return text[match[0]:match[1]]
	})
}

// filterBasicLogins filters the text after "Basic" when it is the base64 form of user:password.
func filterBasicLogins(text string) (string, bool) {
	return replaceEach(basicLogin(), text, func(match []int) string {
		if isEncodedLogin(text[match[4]:match[5]]) {
			return text[match[2]:match[3]] + filtered
		}
		return text[match[0]:match[1]]
	})
}

// isEncodedLogin tells if base64 text is a login. The padding can be absent.
func isEncodedLogin(text string) bool {
	text = strings.TrimRight(text, "=")
	if len(text)%4 == 1 {
		// The last character has no full byte.
		text = text[:len(text)-1]
	}
	login, err := base64.RawStdEncoding.DecodeString(text)
	return err == nil && utf8.Valid(login) && strings.Contains(string(login), ":") &&
		!strings.ContainsFunc(string(login), unicode.IsControl)
}

// filterPrivateKeys filters each private key in PEM form, also when its end is cut. A text about the
// start line stays. The body of a key ends at the next BEGIN line, so the loop reads each part one time.
func filterPrivateKeys(text string) (string, bool) {
	s := newSource(text, false)
	e := edits{text: text}
	start := 0
	for {
		begin := keyBegin().FindStringIndex(text[start:])
		if begin == nil {
			break
		}
		first, body := start+begin[0], start+begin[1]
		line := keyLine().FindStringIndex(text[body:])
		end, lineEnd := len(text), len(text)
		if line != nil {
			end, lineEnd = body+line[0], body+line[1]
		}
		s.count(lineEnd - start)
		if s.isOver() {
			e.replace(start, len(text), filtered)
			break
		}
		if line != nil && strings.HasPrefix(text[end:], "-----END") {
			end = lineEnd
		} else if rest := text[body:end]; !keyBody().MatchString(rest) && !hasKeyCharacters(rest) {
			start = body
			continue
		}
		e.replace(first, end, filtered)
		start = end
	}
	return e.finish()
}

// hasKeyCharacters tells if the text has a part of a key in it. Each line can have other text before the
// key, for example the time of a log. A part of a key has 16 or more base64 characters, with a capital, a
// small letter and a digit. A path such as "/etc/ssl/private/server" is not a part of a key.
func hasKeyCharacters(text string) bool {
	for index := 0; index < len(text); {
		size := length(text[index:], base64Chars)
		part := text[index : index+size]
		index += size + 1
		if size >= 16 && part[0] != '/' && some(part, uppers) && some(part, lowers) && some(part, digits) {
			return true
		}
	}
	return false
}

// filterEmails filters each email address, also in percent-encoded text.
func filterEmails(text string) (string, bool) {
	c := cleaner{text: text}
	if strings.Contains(text, "@") {
		c.apply(filterPlainEmails)
	}
	if !strings.Contains(text, "%") {
		return c.text, c.changed
	}
	for _, mark := range [...]string{"%40", "%2540"} {
		if strings.Contains(c.text, mark) {
			c.apply(func(text string) (string, bool) { return filterEncodedEmails(text, mark) })
		}
	}
	return c.text, c.changed
}

// filterPlainEmails reads each character a fixed number of times. A name has no "@", so it starts after
// the "@" before it.
func filterPlainEmails(text string) (string, bool) {
	e := edits{text: text}
	for index := 0; index < len(text); {
		found := strings.IndexByte(text[index:], '@')
		if found < 0 {
			break
		}
		at := index + found
		name := trimEnd(text[index:at], mailChars)
		size := domainLength(text[at+1:])
		start := index + len(name)
		index = at + 1
		if start < at && size > 0 {
			index += size
			e.replace(start, index, filtered)
		}
	}
	return e.finish()
}

// filterEncodedEmails filters each email address with the mark in place of "@".
func filterEncodedEmails(text, mark string) (string, bool) {
	s := newSource(text, false)
	e := edits{text: text}
	for start := 0; start < len(text); {
		found := strings.Index(text[start:], mark)
		if found < 0 {
			break
		}
		at := start + found
		name := s.back(start, at, mailChars)
		host := at + len(mark)
		s.count(found + s.run(host, hostChars))
		if s.isOver() {
			e.replace(start, len(text), filtered)
			break
		}
		start = host
		if name == 0 {
			continue
		}
		if size := domainLength(text[host:]); size > 0 {
			start += size
			e.replace(at-name, start, filtered)
		}
	}
	return e.finish()
}

// domainLength returns the length of the full host at the start of the text: one or more labels, and a
// last label of two or more letters. It is 0 when no such host is there.
func domainLength(text string) int {
	found, index := 0, length(text, labelChars)
	for index > 0 && index < len(text) && text[index] == '.' {
		label := text[index+1:]
		if size := length(label, letters); size >= 2 {
			found = index + 1 + size
		}
		size := length(label, labelChars)
		if size == 0 {
			break
		}
		index += 1 + size
	}
	return found
}

// isTokenLike tells if a part of a path is like a token. It has 32 or more characters of
// [A-Za-z0-9_-], a digit, and three or fewer "-" and "_", and is not a UUID. A shorter token stays.
func isTokenLike(part string) bool {
	return len(part) >= 32 && all(part, pathChars) && some(part, digits) &&
		strings.Count(part, "-")+strings.Count(part, "_") <= 3 && !isUUID(part)
}

var pathChars = setOf(alnumChars + "_-")

func isUUID(part string) bool {
	if len(part) != 36 {
		return false
	}
	for i := range len(part) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if part[i] != '-' {
				return false
			}
		} else if !hexes[part[i]] {
			return false
		}
	}
	return true
}

// pathStart returns the index of the path in a URL: after the scheme and the host.
func pathStart(url string) int {
	if url == "" || !letters[url[0]] {
		return 0
	}
	at := length(url, schemeChars)
	if !strings.HasPrefix(url[at:], "://") {
		return 0
	}
	at += len("://")
	if slash := strings.IndexByte(url[at:], '/'); slash >= 0 {
		return at + slash
	}
	return len(url)
}

var schemeChars = setOf(alnumChars + "+.-")
