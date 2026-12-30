package scrub

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// secret is what the key rules tell about a key.
type secret uint8

const (
	// no: the value stays. The text rules still apply to it.
	no secret = iota
	// common: only a word of commonWords matches. In a text, "code: 5" is prose.
	common
	// unclear: the value tells if it is a secret. facts reads it.
	unclear
	// notObject: the value becomes "[Filtered]", but the rules look at each field of an object.
	notObject
	// yes: the value becomes "[Filtered]".
	yes
)

const (
	// maxParent is the longest parent that the rules read. No usual parent is longer.
	maxParent = 64
	// maxKey is the longest key that can have a usual name. The value of a longer secret name is a
	// secret.
	maxKey = 256
	// longestWord is the length of "ccnumber", the longest word of partWords and lastPartWords.
	longestWord = len("ccnumber")
)

// secretWords are the words that make a key sensitive. The key is in the form of normalKey or
// splitKey. hasSecretWord has the words that need a look at the text around them.
var secretWords = [...]string{
	"password", "passwd", "pwd", "passphrase", "passcode", "contrase", "secret", "token", "auth",
	"credential", "cookie", "session", "sessid", "csrf", "xsrf", "jwt", "bearer", "signature", "cvv",
	"api_key", "apikey", "access_key", "accesskey", "private_key", "privatekey", "encryption_key",
	"encryptionkey", "license_key", "licensekey", "access_code", "accesscode", "security_code",
	"securitycode", "verification_code", "verificationcode", "recovery_code", "recoverycode",
	"otpcode", "credit_card", "creditcard", "card_number", "cardnumber",
}

// hintWords has a part of each word of a sensitive key. So a key with none of them needs no more
// work.
var hintWords = [...]string{
	"pass", "pwd", "contrase", "secret", "token", "auth", "cred", "cookie", "sess", "csrf", "xsrf",
	"jwt", "bearer", "sig", "dsn", "cvv", "cvc", "ssn", "key", "code", "clave", "card", "otp", "pin",
	"sid", "number",
}

var (
	secretTable = tableOf(secretWords[:])
	hintTable   = tableOf(hintWords[:])
)

var (
	// partWords match only a whole part of the key. So "otp_code" matches, and "footprint" does not.
	partWords = []string{"sig", "otp", "pin", "sid", "cvc", "cvcs", "ccnumber"}
	// lastPartWords match only the last part of the key. So "db_pass" matches, and "pass_rate" and
	// "boarding_pass" do not.
	lastPartWords = []string{"pass", "dbpass"}
	// commonWords match only the whole key, or its last part after ".", "[" or "]". So "user[code]"
	// matches, and "status_code" does not.
	commonWords = []string{"code", "key", "clave"}
	// strongWords are the words of a password or a token. The other words are also usual words before
	// a colon, so the rule for "key: value" with no quotes uses only these words and the words of the
	// app.
	strongWords = []string{
		"password", "passwd", "pwd", "passphrase", "secret", "token", "api_key", "apikey",
		"access_key", "accesskey", "private_key", "privatekey", "encryption_key", "encryptionkey",
		"credential",
	}
	// passwordWords are the words of a password. A password can have each character, and a token
	// cannot.
	passwordWords = []string{
		"password", "passwd", "pwd", "passphrase", "passcode", "contrase", "secret", "credential",
	}
	// morePartWords also match only a whole part of the key.
	morePartWords = []string{"nip", "clabe", "totp"}
	// sessionWords are the last words of a name that holds a secret in a session.
	sessionWords = []string{
		"senha", "mdp", "llave", "firma", "private", "signing", "seed", "mnemonic", "salt", "reset",
		"magic", "codes", "backup", "ticket", "nonce", "remember", "rememberme", "pat", "verifier",
		"assertion", "hmac", "recovery", "answer",
	}
	// validations are the last words of the name of an object with the messages or the rules of a
	// validation. In it, a sentence under "password" tells about the password.
	validations = []string{"errors", "rules", "messages", "validation", "failed"}
	// messageNames are the names of validations with messages. There, a sentence can have two words.
	messageNames = []string{"errors", "messages", "validation"}
	// holderFields are the fields of an object "session" or "auth" that hold the secret.
	holderFields = []string{"value", "hash", "data", "payload", "basic", "digest"}
	// inputParents are the names of an object with the parameters of a query or of a form.
	inputParents = []string{
		"query", "query_string", "querystring", "query_params", "search_params", "url_params", "form",
		"form_data", "post_data", "request_body", "_get", "_post", "_request",
	}
	// requestParents are the names of an object with the data of a request or of an answer. There,
	// the value of "code" tells if it is a code of one use.
	requestParents = []string{"post", "get", "input", "params", "payload", "body"}
	// answerNames are the last words of the name of an object with an answer or an error. In it, each
	// "code" is a cause.
	answerNames = []string{"response", "responses", "error", "errors", "exception", "exceptions"}
	// requestNames are the last words of the name of an object with a request. It can be in an object
	// with a name of answerNames.
	requestNames = []string{"request", "req", "config"}
	// tokenParents are the last words of the name of an object with tokens.
	tokenParents = []string{"token", "tokens", "jwt", "jwts", "oauth", "credentials"}
	// tokenFields are the names of a token in an object with tokens.
	tokenFields = []string{"access", "refresh"}
)

// moreWords are more secret words.
var moreWords = pattern(
	"(?:backup|recovery|verification|mfa|2_?fa|two_?factor|one_?time|login|sms)_?code",
)

// pattern compiles a regular expression on its first use, so the start of the app does not wait.
func pattern(text string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(text) })
}

var (
	keyMarks      = setOf("- ")
	partMarks     = setOf("_.[]")
	nameMarks     = setOf(".[]")
	parentMarks   = setOf(".[]$")
	notNormal     = setOf(upperChars + "- ").high()
	notLetters    = letters.not()
	notLowers     = lowers.not()
	vowels        = setOf("aeiou")
	lowerOrDigits = setOf(lowerChars + digitChars)
)

// A table has words by their first byte.
type table [256][]string

func tableOf(words []string) *table {
	t := new(table)
	for _, word := range words {
		t[word[0]] = append(t[word[0]], word)
	}
	return t
}

// isIn tells if the text has one of the words.
func (t *table) isIn(text string) bool {
	for i := range len(text) {
		for _, word := range t[text[i]] {
			if strings.HasPrefix(text[i:], word) {
				return true
			}
		}
	}
	return false
}

// normalKey returns the form of a key for the words: lower case, with "_" in place of each "-" and
// each space. So "X-Api-Key" and "Client Secret" match.
func normalKey(key string) string {
	if !some(key, notNormal) {
		return key
	}
	key = lower(key)
	if !some(key, keyMarks) {
		return key
	}
	return strings.NewReplacer("-", "_", " ", "_").Replace(key)
}

// exactKey returns the form of a key for the option Allow: normalKey with no "_". So
// "authProvider", "auth-provider" and "auth_provider" are one name.
func exactKey(key string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(lower(key))
}

// splitKey is normalKey with "_" between the words of a camel case key. So "dbPass" is "db_pass".
// With acronyms, "DBPass" is also "db_pass", but "CVCs" is "cv_cs", so a rule must read the two
// forms.
func splitKey(key string, acronyms bool) string {
	if !some(key, uppers) {
		return normalKey(key)
	}
	var out strings.Builder
	out.Grow(len(key) + 4)
	for i := range len(key) {
		if i > 0 && uppers[key[i]] {
			before := key[i-1]
			if lowerOrDigits[before] || (acronyms && uppers[before] && i+1 < len(key) && isLower(key[i+1])) {
				out.WriteByte('_')
			}
		}
		out.WriteByte(key[i])
	}
	return normalKey(out.String())
}

// hasAppWord tells if the key has one of the words of the app.
func hasAppWord(key string, words []string) bool {
	if len(words) == 0 {
		return false
	}
	isIn := func(form string) bool {
		return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(form, word) })
	}
	return isIn(normalKey(key)) || (some(key, uppers) && isIn(splitKey(key, true)))
}

// keyRule returns the default rule for a key. parent is the key of the object that has this key, or
// an empty text. isInput tells that the key is a parameter, a header or a part of a body. There,
// "code" can be a code of one use.
func keyRule(key, parent string, isInput bool) secret {
	if len(parent) > maxParent {
		parent = ""
	}
	if holder := holderOf(parent); holder != "" {
		if areDigits(key) {
			// "auth": {"0": "ana", "1": "hunter2"} is a list.
			return yes
		}
		name := onlyWord(key)
		if isOneOf(name, holderFields...) || (holder == "session" && isSame(name, "id")) {
			return notObject
		}
	}
	rule := defaultRule(key, parent)
	if rule != yes && hasMoreWord(key) {
		rule = yes
	}
	switch {
	case rule == yes && len(key) > maxKey:
		return yes
	case rule == yes && (isUnder(key, parent, validations) || usualOf(key).kind != notUsual):
		return unclear
	case rule == yes && holderOf(key) != "":
		return notObject
	case rule == common && isCodeOrKey(key):
		return codeRule(key, parent, isInput)
	case rule == no && isTokenField(key, parent):
		return unclear
	}
	return rule
}

// codeRule returns the rule for the names "code" and "key".
func codeRule(key, parent string, isInput bool) secret {
	name := withParent(key, parent)
	switch {
	case name != "" && isSecretName(name):
		return yes
	case isInput:
		return common
	case isCode(key) && isRequest(parent):
		return unclear
	case isInputName(parent):
		return common
	}
	return no
}

// isTokenField tells if the key is "access" or "refresh" in an object with tokens.
func isTokenField(key, parent string) bool {
	return isOneOf(onlyWord(key), tokenFields...) &&
		(holderOf(parent) != "" || endsWithWord(parent, tokenParents))
}

// defaultRule reads only the words of the key, and the words of the parent for "code" and "key".
func defaultRule(key, parent string) secret {
	normal := normalKey(key)
	if !hintTable.isIn(normal) {
		return no
	}
	rule := wordsRule(normal, splitKey(key, true))
	if rule == no && some(key, uppers) {
		// "CVCs" is one word, and "sID" and "pIN" are also one word.
		rule = wordsRule("", splitKey(key, false))
		if rule == no {
			rule = wordsRule("", splitKey(joinShort(key), true))
		}
	}
	if rule == common && isUsualIn(parent, normal) {
		return no
	}
	return rule
}

// wordsRule returns the rule for the two forms of a key.
func wordsRule(normal, splitForm string) secret {
	normal, splitForm = withoutUsualWords(normal, false), withoutUsualWords(splitForm, true)
	if hasSecretWord(normal) || hasSecretWord(splitForm) {
		return yes
	}
	before, last := "", ""
	for part := range split(splitForm, partMarks) {
		word := trimEnd(onlyWord(part), digits)
		if slices.Contains(partWords, word) || isPair(last, word) {
			return yes
		}
		if word != "" {
			before, last = last, word
		}
	}
	if slices.Contains(lastPartWords, last) && (last != "pass" || before != "boarding") {
		return yes
	}
	name, outer := lastNames(splitForm)
	if slices.Contains(commonWords, name) && !isUsualIn(outer, name) {
		return common
	}
	return no
}

// isPair tells if two parts of a key are one word, for example "pass_code" and "cc_number".
func isPair(first, second string) bool {
	second = strings.TrimSuffix(second, "s")
	return (first == "pass" && (second == "code" || second == "word" || second == "phrase")) ||
		(first == "cc" && second == "number")
}

// hasSecretWord tells if the form of a key has a secret word.
//
// "ssn" and "dsn" are also in usual names such as "className" and "goods_name". There, a vowel comes
// after them, because the next word starts with "n". So they match at the start of a part, before
// "url", "enc" and "id", and before all that is not a vowel.
func hasSecretWord(form string) bool {
	if secretTable.isIn(form) {
		return true
	}
	for start := 0; ; {
		found := strings.Index(form[start:], "sn")
		if found < 0 {
			return false
		}
		at := start + found
		start = at + 2
		if at == 0 || (form[at-1] != 's' && form[at-1] != 'd') {
			continue
		}
		rest := form[start:]
		if at == 1 || !lowerOrDigits[form[at-2]] || rest == "" || !vowels[rest[0]] ||
			strings.HasPrefix(rest, "url") || strings.HasPrefix(rest, "enc") || strings.HasPrefix(rest, "id") {
			return true
		}
	}
}

// onlyWord returns the part of a key with no symbol around it: "$pin" is "pin".
func onlyWord(part string) string {
	if part == "" || (alnum[part[0]] && alnum[part[len(part)-1]]) {
		return part
	}
	return strings.TrimFunc(part, isNotAlphanumeric)
}

// lastNames returns the last two names of a key between ".", "[" and "]". The last one is the first
// result.
func lastNames(key string) (name, outer string) {
	for part := range splitBack(key, nameMarks) {
		word := onlyWord(part)
		if word == "" {
			continue
		}
		if name != "" {
			return name, word
		}
		name = word
	}
	return name, ""
}

// isUsualIn tells if "code" or "key" is usual in this parent, for example "code" in "country", in
// "errors" and in "paymentError".
func isUsualIn(parent, name string) bool {
	if parent == "" || len(parent) > maxParent || (name != "code" && name != "key") {
		return false
	}
	last := lastPart(splitKey(parent, true), notLowers)
	if name == "key" {
		return last == "sort" || last == "cache"
	}
	switch last {
	case "country", "countries", "currency", "currencies", "postal", "zip", "error", "errors", "status",
		"exception":
		return true
	}
	return false
}

// joinShort makes one word of a small letter with capitals after it: "sID" is "sid".
func joinShort(key string) string {
	var out strings.Builder
	out.Grow(len(key))
	for start := 0; start < len(key); {
		// A word goes to the first byte that is not a letter.
		end := start + length(key[start:], letters)
		if end < len(key) {
			end++
		}
		word := key[start:end]
		start = end
		if len(word) > 1 && isLower(word[0]) && isUpper(word[1]) {
			rest := word[1:]
			rest = rest[length(rest, uppers):]
			if !some(rest, uppers) {
				word = lowerASCII(word)
			}
		}
		out.WriteString(word)
	}
	return out.String()
}

// withoutUsualWords puts "_" in place of the usual words that have a word of the rules: "author" but
// not "authorize", "secretary", "possession", and a number of tokens or of session minutes. The other
// parts of the key still obey the rules, for example "author_token", "authorssn" and "authorspin".
//
// isSplit is true for the form with a border at each capital. Only that form shows where a word ends:
// "secretaryName" stays, and "secretaryname" does not.
func withoutUsualWords(key string, isSplit bool) string {
	var out strings.Builder
	copied := 0
	for at := 0; at < len(key); {
		size := 0
		rest := key[at:]
		switch key[at] {
		case 'a':
			size = authorLength(rest)
			if size == 0 {
				size = otherLength(rest, isSplit && at > 0 && isLower(key[at-1]))
			}
		case 'p':
			size = otherLength(rest, false)
		case 't':
			size = countLength(rest)
		case 's':
			size = countLength(rest)
			if size == 0 {
				size = secretaryLength(rest, isSplit)
			}
		}
		if size == 0 {
			at++
			continue
		}
		out.WriteString(key[copied:at])
		out.WriteByte('_')
		at += size
		copied = at
	}
	if copied == 0 {
		return key
	}
	out.WriteString(key[copied:])
	return out.String()
}

// authorLength returns the length of "author", "authors", "authored", "authoring", "authority" or
// "authorship" at the start of the text. It is 0 when the text starts with none of them.
func authorLength(text string) int {
	rest, isAuthor := strings.CutPrefix(text, "author")
	if !isAuthor {
		return 0
	}
	verb := strings.TrimPrefix(rest, "_")
	if strings.HasPrefix(verb, "is") || strings.HasPrefix(verb, "iz") {
		return 0
	}
	for _, end := range [...]string{"ship", "ity", "ing", "ed", "s"} {
		if after, has := strings.CutPrefix(rest, end); has && endsWordHere(after) {
			return len("author") + len(end)
		}
	}
	return len("author")
}

// endsWordHere tells if a word ends before this text: no letter comes next, or a short word of the
// rules comes next, as in "authorspin". It reads no more than the longest of these words, because a
// key can have "author" many times.
func endsWordHere(rest string) bool {
	word := rest[:min(len(rest), longestWord+1)]
	word = word[:length(word, lowers)]
	return word == "" || slices.Contains(partWords, word) || slices.Contains(lastPartWords, word) ||
		(word == "cc" && strings.HasPrefix(rest, "cc_number"))
}

// countLength returns the length of "token_count", "session_minutes" and the same forms at the start
// of the text. The number must be the end of a name.
func countLength(text string) int {
	rest, isCount := strings.CutPrefix(text, "token")
	if !isCount {
		rest, isCount = strings.CutPrefix(text, "session")
	}
	if !isCount {
		return 0
	}
	rest = strings.TrimPrefix(strings.TrimPrefix(rest, "s"), "_")
	for _, word := range [...]string{"count", "limit", "lifetime", "minutes", "seconds"} {
		if after, has := strings.CutPrefix(rest, word); has {
			if after == "" || after[0] == ']' {
				return len(text) - len(after)
			}
			return 0
		}
	}
	return 0
}

// otherLength returns the length of "authentic", of "possession", or of "assess" before "id", at the
// start of the text. "authenticated" is about a login. inWord tells that a letter comes before the
// text, as in "canvassessid".
func otherLength(text string, inWord bool) int {
	if rest, has := strings.CutPrefix(text, "authentic"); has {
		if strings.HasPrefix(rest, "a") {
			return 0
		}
		return len("authentic")
	}
	if strings.HasPrefix(text, "possession") {
		return len("possession")
	}
	if !inWord && strings.HasPrefix(text, "assessid") {
		return len("assess")
	}
	return 0
}

// secretaryLength returns the length of "secretary", "secretaria", "secretario", "secretariat" or a
// plural of them at the start of the text. With hasBorder, no letter can come after the word.
func secretaryLength(text string, hasBorder bool) int {
	rest, has := strings.CutPrefix(text, "secretar")
	if !has {
		return 0
	}
	for _, end := range [...]string{"y", "ies", "iats", "iat", "ias", "ia", "ios", "io"} {
		after, has := strings.CutPrefix(rest, end)
		if has && (!hasBorder || after == "" || !isLower(after[0])) {
			return len("secretar") + len(end)
		}
	}
	return 0
}

// isSecretName tells if the full name is a secret name.
func isSecretName(name string) bool { return defaultRule(name, "") == yes || hasMoreWord(name) }

// hasMoreWord tells if the key has a secret word that defaultRule does not have.
func hasMoreWord(key string) bool {
	hasCode := hasWord(key, "code")
	if !hasCode && !hasWord(key, "nip") && !hasWord(key, "clabe") && !hasWord(key, "totp") {
		return false
	}
	form := splitKey(key, true)
	if hasCode && moreWords().MatchString(form) {
		return true
	}
	for part := range split(form, partMarks) {
		if slices.Contains(morePartWords, trimEnd(onlyWord(part), digits)) {
			return true
		}
	}
	return false
}

// holderOf returns "session" or "auth" when the full name is one of them, or a store of one of them.
// The rules read the fields of such an object. PHP writes "$_SESSION".
func holderOf(name string) string {
	word := onlyWord(name)
	switch {
	case len(word) < len("auth") || len(word) > len("session_store"):
		return ""
	case isOneOf(word, "session", "sessionstore", "session_store"):
		return "session"
	case isOneOf(word, "auth", "authstore", "auth_store"):
		return "auth"
	}
	return ""
}

// isSessionSecret tells if a name ends with a word of sessionWords. In a session, it holds a secret.
func isSessionSecret(key string) bool {
	start := max(0, len(key)-maxParent)
	for !isBorder(key, start) {
		start++
	}
	end := key[start:]
	// Laravel writes "remember_web_" and a SHA-1.
	if at := strings.LastIndexByte(end, '_'); at >= 0 && len(end)-at-1 == 40 && all(end[at+1:], hexes) {
		end = end[:at]
	}
	name := trimEnd(end, notLetters)
	for _, word := range [...]string{"me", "web"} {
		if endsWithWord(name, []string{word}) {
			// "remember_me" and "rememberMe"
			return endsWithWord(name[:len(name)-len(word)], []string{"remember"})
		}
	}
	return endsWithWord(name, sessionWords)
}

// An answer tells if an object is in an answer.
type answer uint8

const (
	// unknown: the name does not change it.
	unknown answer = iota
	inAnswer
	inRequest
)

// answerOf tells if the object with this name is in an answer.
func answerOf(name string) answer {
	if endsWithWord(name, answerNames) {
		return inAnswer
	}
	if endsWithWord(name, requestNames) {
		return inRequest
	}
	return unknown
}

// endsWithWord tells if the last word of the name is one of the words: "response" in "apiResponse".
func endsWithWord(name string, words []string) bool {
	if name == "" || len(name) > maxParent {
		return false
	}
	end := trimEnd(name, notLetters)
	// This check needs no copy of the name, and most names do not pass it.
	if !slices.ContainsFunc(words, func(word string) bool { return endsWith(end, word) }) {
		return false
	}
	last := lastPart(trimEnd(splitKey(name, true), notLowers), notLowers)
	return slices.Contains(words, last)
}

// isUnder tells if the key is in an object with one of the names: "password" and "password.required"
// in "errors", and "errors.password".
func isUnder(key, parent string, names []string) bool {
	if endsWithWord(parent, names) {
		return true
	}
	if !some(key, nameMarks) {
		return false
	}
	count := 0
	for name := range splitBack(key, nameMarks) {
		if name == "" {
			continue
		}
		if count++; count == 2 {
			return endsWithWord(name, names)
		}
	}
	return false
}

// lastName returns the last part of a key: "code" in "user[code]".
func lastName(key string) string {
	name, _ := lastNames(key)
	return name
}

// isCodeOrKey tells if the last part of a key is "code" or "key".
func isCodeOrKey(key string) bool { return isOneOf(lastName(key), "code", "key") }

func isCode(key string) bool { return isSame(lastName(key), "code") }

// withParent returns the name of the parent and the last part of the key: "api_key" for "key" in
// "api", and for "api.key". It is empty when there is no such name.
func withParent(key, parent string) string {
	name, outer := lastNames(key)
	if name == "" {
		return ""
	}
	if outer == "" {
		outer = lastName(parent)
	}
	if outer == "" || len(outer) > maxParent {
		return ""
	}
	return outer + "_" + name
}

// isInputName tells if the object with this name has the parameters of a query or a form.
func isInputName(parent string) bool {
	name := parentName(parent)
	return slices.Contains(inputParents, name) || strings.HasSuffix(name, "_query")
}

// isRequest tells if the object with this name has the data of a request.
func isRequest(parent string) bool {
	return isInputName(parent) || slices.Contains(requestParents, parentName(parent))
}

// parentName returns the last part of the name of an object: "body" in "request.body".
func parentName(parent string) string {
	if parent == "" || len(parent) > maxParent {
		return ""
	}
	return lastPart(strings.TrimRightFunc(splitKey(parent, true), isNotAlphanumeric), parentMarks)
}

// isPhoneID tells if the name is the name of the number of a phone. It can pass the check of a card.
func isPhoneID(name string) bool {
	if len(name) > maxParent || !hasWord(name, "imei") {
		return false
	}
	for part := range split(splitKey(name, true), notLetters) {
		if part == "imei" {
			return true
		}
	}
	return false
}

// isStrong tells if the key ends with a word of strongWords or of the app.
func isStrong(key string, words []string) bool {
	normal := normalKey(key)
	end := strings.TrimSuffix(normal, "s")
	isEnd := func(word string) bool { return strings.HasSuffix(normal, word) || strings.HasSuffix(end, word) }
	return slices.ContainsFunc(strongWords, isEnd) || slices.ContainsFunc(words, isEnd)
}

// hasStrong tells if the key has a word of strongWords or of the app.
func hasStrong(key string, words []string) bool {
	normal := normalKey(key)
	isIn := func(word string) bool { return strings.Contains(normal, word) }
	return slices.ContainsFunc(strongWords, isIn) || slices.ContainsFunc(words, isIn)
}

// isPassword tells if the key is the name of a password.
func isPassword(key string) bool {
	normal := normalKey(key)
	return slices.ContainsFunc(passwordWords, func(word string) bool { return strings.Contains(normal, word) }) ||
		endsWithWord(key, lastPartWords)
}
