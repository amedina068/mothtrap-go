package scrub

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file has the rules for the login of a URL or of a host: "https://ana@example.com:hunter2@host" and
// "ana:hunter2@host.com", also in percent-encoded text. An email address can stay, so these rules must
// tell a password from the name of an address.

var (
	// encodedURLStart is "://" in percent-encoded text, also when the text is encoded two times.
	encodedURLStart = pattern(`(?i)(?::|%(?:25)*3a)(?:%(?:25)*2f){2}`)
	// encodedHostLogin is user:password@host.com in percent-encoded text.
	encodedHostLogin = pattern(`(?i)([a-z0-9._+\-]*)%(?:25)*3a` +
		`((?:[a-z0-9._~+!*$\-]|%(?:25)*` +
		`(?:[489a-f][0-9a-f]|2[1-9a-f]|3[0-9b-f]|5[0-9a-f]|6[0-9a-f]|7[0-9a-e]))+)` +
		`%(?:25)*40(?:[a-z0-9\-]+\.)+[a-z]{2,}`)
)

// labels are the words before a colon and an address: "to:ana@example.com".
var labels = []string{
	"mailto", "email", "emails", "mail", "correo", "to", "from", "cc", "bcc", "customer", "contact",
	"recipient", "sender", "sip", "sips", "acct", "xmpp",
}

// ownerNames are more words before an "=" and an address: "log:user=ana@example.com".
var ownerNames = []string{"user", "username", "login", "owner", "author"}

const (
	maxPortDigits = 5
	// maxSeconds is the longest part of a time after its last ":", for example "55.123456+00".
	maxSeconds = 16
)

var (
	// textMarks are the marks between two parts of a text such as "10:30,ana@example.com". A password
	// can also have them.
	textMarks = setOf(",;&?#(|")
	// brackets are more marks of a password. In other texts, they are around an address or in a path,
	// for example "<ana@example.com>" and "localhost:80/users/ana@example.com".
	brackets     = setOf(")/[]{}'\"`<>\\")
	listMarks    = setOf(",;")
	hostListEnds = setOf(",;()[]")
	portChars    = setOf(digitChars + "[]:\\")
	urlNameMarks = setOf("@=,;&?#")
	loginStarts  = setOf(spaceChars + "=,;(@")
	afterString  = setOf(",;)]}>\\")
	secondsChars = setOf(digitChars + ".+-Z")
	atSigns      = setOf("@")
	fieldChars   = setOf(lowerChars + upperChars + "_")
)

// isHost tells if the text is a full host: "db.example.com", "localhost" and "10.0.0.5".
func isHost(text string) bool {
	if isSame(text, "localhost") || isDomain(text) {
		return true
	}
	if strings.Count(text, ".") != 3 {
		return false
	}
	for number := range split(text, dot) {
		if len(number) > 3 || !areDigits(number) {
			return false
		}
	}
	return true
}

// isDomain tells if the full text is a host with a dot.
func isDomain(text string) bool { return text != "" && domainLength(text) == len(text) }

// character returns the character at the index and the index after it. In encoded text, "%40" and "%2540"
// are "@". The character is none at the end of the text.
func character(text string, index int, isEncoded bool) (char, next int) {
	char = byteAt(text, index)
	if !isEncoded || char != '%' {
		return char, index + 1
	}
	at := index + 1
	for strings.HasPrefix(text[min(at, len(text)):], "25") && hexAt(text, at+2) != none {
		at += 2
	}
	if code := hexAt(text, at); code != none {
		return code, at + 2
	}
	return char, index + 1
}

// hexAt returns the value of the two hexadecimal digits at the index, or none.
func hexAt(text string, index int) int {
	if !hexes.has(byteAt(text, index)) || !hexes.has(byteAt(text, index+1)) {
		return none
	}
	return hexValue(text[index])<<4 | hexValue(text[index+1])
}

func hexValue(char byte) int {
	if isDigit(char) {
		return int(char - '0')
	}
	return int(char|0x20-'a') + 10
}

// decodePercent decodes a percent-encoded text. A character that is not ASCII becomes "?".
func decodePercent(text string) string {
	out := make([]byte, 0, len(text))
	for index := 0; index < len(text); {
		char, next := character(text, index, true)
		if char >= utf8.RuneSelf {
			char = '?'
		}
		out = append(out, byte(char))
		index = next
	}
	return string(out)
}

// A piece is the text after the last "@" or after a ":".
type piece struct {
	start      int
	afterColon bool
	hasDot     bool
	// isPort: it is a port, or a part of an address of IP version 6.
	isPort bool
}

func (p *piece) read(char int) {
	p.hasDot = p.hasDot || char == '.'
	p.isPort = p.isPort && portChars.has(char)
}

// isHost tells if the text to the index is a host or a port, and not a part of a password.
func (p *piece) isHost(text string, index int) bool {
	if p.afterColon {
		return p.isPort
	}
	return p.hasDot || isSame(text[p.start:index], "localhost")
}

// A login is the login of one URL.
type login struct {
	// colon is the index of the first ":", and password is the index after it.
	colon, password int
	// at is the index of the last "@".
	at int
	// hasAddress: the user has an "@".
	hasAddress bool
	// end is the index where the search for the next URL starts.
	end int
}

// readLogin reads the login that starts at the index. It goes to the last "@" before a "/", a "?", a
// "#", a quote or white space.
//
// A password can also have these marks, but no white space. So the login goes on after a mark when the
// text before the mark is not a host or a port, and more text with an "@" follows.
func readLogin(text string, start int, isEncoded bool) login {
	l := login{colon: none, at: none}
	p := piece{start: start, isPort: true}
	index := start
scan:
	for index < len(text) {
		char, next := character(text, index, isEncoded)
		switch {
		case char == '<' || char == '>' || spaces.has(char):
			break scan
		case (char == '&' || char == '"' || char == '\'') && isEncoded && next == index+1:
			// In encoded text, this mark ends the parameter that has the URL.
			break scan
		case char == '@':
			l.at = index
			p = piece{start: next, isPort: true}
		case char == ':':
			if startsURL(text, next, isEncoded) {
				break scan
			}
			isFirst := l.colon == none
			if isFirst {
				l.colon, l.password = index, next
				l.hasAddress = l.at != none
			}
			if isFirst || l.at != none {
				p = piece{start: next, afterColon: true, isPort: true}
			} else {
				p.read(char)
			}
		case char == '/' || char == '?' || char == '#' || quotes.has(char):
			if (l.at == none && l.colon == none) || p.isHost(text, index) {
				break scan
			}
		default:
			p.read(char)
		}
		index = next
	}
	l.end = index
	return l
}

// startsURL tells if the two "/" of a URL are at the index. They come after its first ":".
func startsURL(text string, index int, isEncoded bool) bool {
	for range 2 {
		for byteAt(text, index) == '\\' {
			index++
		}
		char, next := character(text, index, isEncoded)
		if char != '/' {
			return false
		}
		index = next
	}
	return true
}

// urlStart returns the index of the next "://" and the index after it. JSON text can have `:\/\/`.
func urlStart(text string, index int, isEncoded bool) (start, end int) {
	if isEncoded {
		if found := encodedURLStart().FindStringIndex(text[index:]); found != nil {
			return index + found[0], index + found[1]
		}
		return none, none
	}
	for {
		found := strings.IndexByte(text[index:], ':')
		if found < 0 {
			return none, none
		}
		start = index + found
		index = start + 1
		if startsURL(text, index, false) {
			end = index + length(text[index:], slashChars) + 1
			return start, end + length(text[end:], slashChars) + 1
		}
	}
}

// filterURLLogins filters the password of each URL. The host stays. If the user is an address, or if the
// login has no password, the full login goes away: it can be a token.
func filterURLLogins(text string, isEncoded bool) (string, bool) {
	e := edits{text: text}
	index := 0
	for {
		scheme, start := urlStart(text, index, isEncoded)
		if scheme == none {
			break
		}
		index = start
		if !alnum.has(byteAt(text, scheme-1)) {
			continue
		}
		l := readLogin(text, start, isEncoded)
		index = min(l.end, len(text))
		if l.at == none {
			continue
		}
		from := start
		if l.colon != none && l.colon < l.at {
			if !l.hasAddress && !strings.Contains(text[start:l.colon], "%40") {
				from = l.password
			}
		} else if some(text[start:l.at], hostListEnds) {
			// A list of hosts is not a login.
			continue
		}
		if from < l.at && text[from:l.at] != filtered {
			e.replace(from, l.at, filtered)
		}
	}
	return e.finish()
}

// A hostLogin is the place of user:password@host.com in a text.
type hostLogin struct {
	user, colon, password, at, end int
}

// findHostLogin finds the first user:password@host.com from the index, with no scheme. The password goes to
// the last "@" before a host.
func findHostLogin(text string, index int, isEncoded bool) (found hostLogin, has bool) {
	if isEncoded {
		groups := encodedHostLogin().FindStringSubmatchIndex(text[index:])
		if groups == nil {
			return hostLogin{}, false
		}
		return hostLogin{
			user: index + groups[2], colon: index + groups[3], password: index + groups[4], at: index + groups[5],
			end: index + groups[1],
		}, true
	}
	for start := index; ; {
		colon := strings.IndexByte(text[start:], ':')
		if colon < 0 {
			return hostLogin{}, false
		}
		colon += start
		password := colon + 1
		size := strings.IndexFunc(text[password:], func(char rune) bool { return char == ':' || unicode.IsSpace(char) })
		end := len(text)
		if size >= 0 {
			end = password + size
		}
		for at := end; ; {
			at = strings.LastIndexByte(text[password:at], '@') + password
			if at <= password {
				break
			}
			if size := domainLength(text[at+1 : end]); size > 0 {
				user := index + len(trimEnd(text[index:colon], mailChars))
				return hostLogin{user: user, colon: colon, password: password, at: at, end: at + 1 + size}, true
			}
		}
		start = password
	}
}

// filterHostLogins filters the password of each user:password@host.com in a text with "@". The rules for a
// key with a value come first, because they can filter more: "password: a:b@host.com".
func filterHostLogins(text string) (string, bool) { return hostLogins(text, false) }

// filterEncodedHostLogins is filterHostLogins for a text with "%40" or "%2540" in place of "@".
func filterEncodedHostLogins(text string) (string, bool) { return hostLogins(text, true) }

// hostLogins filters the password of user:password@host.com. An address after a label stays, but not before
// a port or a path: "email:ana@example.com".
func hostLogins(text string, isEncoded bool) (string, bool) {
	e := edits{text: text}
	index, limit := 0, len(text)
	for {
		found, has := findHostLogin(text[:limit], index, isEncoded)
		if !has {
			break
		}
		if limit == len(text) {
			if end := loginStringEnd(text[found.password:found.at]); end != none {
				// The text has a login before the end of the string, or no login.
				index = found.user
				limit = found.password + end
				if _, has := findHostLogin(text[:limit], index, isEncoded); !has {
					index, limit = limit, len(text)
				}
				continue
			}
		}
		index = found.end
		if limit < len(text) {
			index = max(index, limit)
		}
		limit = len(text)
		end, next := passwordEnd(text, found, isEncoded)
		if next != none {
			index = next
		}
		if end != none {
			e.replace(found.password, end, filtered)
		}
	}
	return e.finish()
}

// passwordEnd returns the end of the password of a login, or none when the text is not a password. next is
// the index where the search goes on, or none for the index after the host.
func passwordEnd(text string, l hostLogin, isEncoded bool) (end, next int) {
	user, password := text[l.user:l.colon], text[l.password:l.at]
	clean := password
	if isEncoded {
		clean = decodePercent(password)
	}
	end = l.at
	mark, afterMark := character(text, l.end, isEncoded)
	after, _ := character(text, afterMark, isEncoded)
	isServer := mark == '/' || (mark == ':' && digits.has(after))
	if !isEncoded && isAddressList(clean) {
		// Only the first address of a list can be a login.
		isServer = false
		clean = firstPart(clean, atSigns)
		end = l.password + len(clean)
	}
	if some(clean, brackets) {
		if !isBracketPassword(user, clean, text[:l.user], mark) {
			// A login can start in this text: "smtp://ana@a.test:hunter2@b.test".
			last := strings.LastIndexByte(password, '%')
			if !isEncoded {
				last = len(password) - len(lastPart(password, brackets)) - 1
			}
			return none, l.password + last + 1
		}
		isServer = true
	}
	if user == "" && byteAt(text, l.user-1) == ':' && areMailboxes(clean, textMarks) {
		// "mail::send(ana@example.com)"
		return none, none
	}
	if isLoginPassword(user, clean, isServer) {
		return end, none
	}
	return none, none
}

// loginStringEnd returns the end of the string or of the tag that has the login: the first quote in
// `ab","c":1`. A quote before more text is a part of a password. The result is none when there is no end.
func loginStringEnd(password string) int {
	_, first := utf8.DecodeRuneInString(password)
	for i := first; i < len(password); i++ {
		next := byteAt(password, i+1)
		if quotes[password[i]] && (next == none || afterString.has(next)) {
			return i
		}
		if password[i] == '<' && next == '/' {
			return i
		}
	}
	return none
}

// isBracketPassword tells if the text between a colon and an "@" is a password, when it has a byte of
// brackets. before is the text before the user, and after is the character after the host.
func isBracketPassword(user, text, before string, after int) bool {
	isURL := strings.HasSuffix(before, "/")
	// `"email":"ana@example.com"`, "to:<ana@example.com>" and "https://a.test/ana@example.com"
	if brackets[text[0]] && !isURL {
		return false
	}
	// A key in quotes and a method of a type: `"id":7,"ana@example.com"` and "A::b{ana@a.test}"
	if user == "" && before != "" && !loginStarts[before[len(before)-1]] {
		return false
	}
	last := lastPart(text, brackets)
	if len(last) == len(text) {
		return true
	}
	if isURL {
		// filterURLLogins already filtered the login of the URL.
		return !strings.Contains(text, filtered) &&
			(isDatabaseURL(before) || !isMailbox(lastPart(last, urlNameMarks)))
	}
	if !isMailbox(last) {
		return true
	}
	// "to:Ana<ana@example.com>" and "x:'ana@example.com'"
	open := text[len(text)-len(last)-1]
	if open != '/' && after == closeOf(open) {
		return false
	}
	// "localhost:8080/users/ana@example.com", "main.go:12)ana@example.com" and "10:30]ana@example.com"
	first := firstPart(text, brackets)
	isHostName := strings.Contains(user, ".") || isLabel(user, "localhost")
	isPort := isHostName && len(first) <= maxPortDigits && areDigits(first)
	isTime := areDigits(user) && first != "" && isDigit(first[0]) && len(first) <= maxSeconds
	return !isPort && !isTime && !isLabel(user, labels...)
}

// isDatabaseURL tells if the text ends with a scheme that is not a scheme of the web. The server of a
// database has no path such as "http://web:80/users/ana@example.com".
func isDatabaseURL(before string) bool {
	scheme, has := strings.CutSuffix(before, "://")
	return has && !slices.ContainsFunc([]string{"http", "https", "ws", "wss"}, func(name string) bool {
		return strings.HasSuffix(scheme, name)
	})
}

func closeOf(open byte) int {
	switch open {
	case '<':
		return '>'
	case '>':
		return '<'
	case '[':
		return ']'
	case '{':
		return '}'
	}
	return int(open)
}

// isAddressList tells if the text is "ana@example.com,eva": a list of addresses with no last host.
func isAddressList(text string) bool {
	last := lastPart(text, listMarks)
	if len(last) == len(text) || !isMailbox(last) {
		return false
	}
	for address := range split(text[:len(text)-len(last)-1], listMarks) {
		name, host, has := strings.Cut(address, "@")
		if !has || !isMailbox(name) || !isDomain(host) {
			return false
		}
	}
	return true
}

// isLoginPassword tells if the text between a colon and the "@" of a host is not the name of an address.
func isLoginPassword(user, text string, isServer bool) bool {
	if isServer {
		return true
	}
	if (user == "" || isLabel(user, labels...)) && areMailboxes(text, listMarks) {
		return false
	}
	last := lastPart(text, textMarks)
	if len(last) == len(text) {
		// "log:email=ana@example.com"
		name, value, has := strings.Cut(text, "=")
		return !has || !isMailbox(value) || (!isLabel(name, labels...) && !isLabel(name, ownerNames...))
	}
	before := text[:len(text)-len(last)-1]
	if name, value, has := strings.Cut(last, "="); has {
		// "status:active,owner=ana@example.com"
		return len(name) < 2 || !all(name, fieldChars) || !isMailbox(value)
	}
	// "10:30:55.123Z,ana@example.com" and "db.test:5432,ana@example.com"
	isTime := areDigits(user) && before != "" && isDigit(before[0]) && len(before) <= maxSeconds &&
		all(before, secondsChars)
	isPort := strings.Contains(user, ".") && len(before) <= maxPortDigits && areDigits(before)
	return (!isTime && !isPort) || !isMailbox(last)
}

// isLabel tells if the last word of the text is one of the words: "email" in "customer_email".
func isLabel(text string, words ...string) bool { return isOneOf(lastPart(text, notLetters), words...) }

func areMailboxes(text string, marks *set) bool {
	for name := range split(text, marks) {
		if !isMailbox(name) {
			return false
		}
	}
	return true
}

// isMailbox tells if the text looks like the name of a mailbox. A text with a capital, a small letter and
// a digit looks like a password.
func isMailbox(text string) bool {
	return text != "" && all(text, mailChars) && (!some(text, uppers) || !some(text, lowers) || !some(text, digits))
}
