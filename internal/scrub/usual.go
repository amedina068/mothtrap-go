package scrub

import (
	"slices"
	"strings"
	"unicode"
)

// A kind tells what a usual name tells about its value.
type kind uint8

const (
	// notUsual: the name can hold a secret.
	notUsual kind = iota
	// ofCount: a number of tokens. All other values are secrets.
	ofCount
	// ofUsage: a number or an object of numbers.
	ofUsage
	// ofWord: a usual word.
	ofWord
	// ofMark: a mark such as "<s>", or a usual word.
	ofMark
	// ofID: the id of a record. It can be random.
	ofID
	// ofCheck: the answer to a check of a card.
	ofCheck
	// ofText: a text that is not random.
	ofText
	// ofForm: the key tells about a password. The value stays only when it has the form.
	ofForm
)

// A form is the form of a value that tells about a password. A person selects a password, so it does
// not look random. The value stays only when it has the form that the end of the name tells.
type form uint8

const (
	formWord      form = iota // password_type: bcrypt
	formFlag                  // password_enabled: 1
	formNumber                // password_attempts: 3
	formDate                  // password_updated_at: 2026-12-24
	formTime                  // token_ttl: 1h
	formAlgorithm             // password_algorithm: argon2id
	formStore                 // session_store: redis
	formClass                 // password_hashers: ["app.auth.Hasher"]
	formPath                  // password_path: /run/secrets/db
	formHost                  // password_domain: auth.example.com
	formVersion               // password_version: 3
	formColor                 // pin_color: #ff0000
	formLabel                 // password_label: Your password
	formSentence              // password_error: The password is too short.
)

type usual struct {
	kind kind
	form form
}

// usualEnds are the ends of a name that tells about a secret and holds none, for example
// "token_type". A long random value under such a name is still a secret. The first end that matches
// counts.
var usualEnds = []struct {
	end  string
	form form
	// isStrict tells that the value has one form after each name, for example "token_ttl: 3600".
	isStrict bool
}{
	{"_type", formWord, false},
	{"_provider", formWord, false},
	{"_status", formWord, false},
	{"_enabled", formFlag, false},
	{"_app", formWord, false},
	{"_method", formWord, false},
	{"_count", formNumber, false},
	{"_at", formDate, false},
	{"_expires_in", formNumber, false},
	{"_driver", formWord, false},
	{"_guard", formWord, false},
	{"_guards", formWord, false},
	{"_model", formClass, false},
	{"_engine", formClass, false},
	{"_backend", formClass, false},
	{"_backends", formClass, false},
	{"_path", formPath, false},
	{"_policy", formWord, false},
	{"_timeout", formNumber, false},
	{"_age", formNumber, false},
	{"_domain", formHost, false},
	{"_expires", formDate, false},
	{"_attempts", formNumber, false},
	{"_origins", formWord, false},
	{"_hashers", formClass, false},
	{"_validators", formClass, false},
	{"_version", formVersion, false},
	{"_balance", formNumber, false},
	{"_color", formColor, false},
	{"_position", formWord, false},
	{"_label", formLabel, false},
	{"_header_name", formWord, false},
	{"_cookie_name", formWord, false},
	{"_defaults", formWord, false},
	{"_generator", formClass, false},
	{"_mode", formWord, false},
	{"_source", formWord, false},
	{"_strength", formWord, false},
	{"_error", formSentence, false},
	{"_secure", formFlag, true},
	{"_length", formNumber, true},
	{"_ttl", formTime, true},
	{"_expiration", formTime, true},
	{"_algorithm", formAlgorithm, true},
	{"_store", formStore, true},
}

var (
	// usualNames are more names that hold no secret. The value of a name with the end "_id" or
	// "_sid" can be random.
	usualNames = []string{
		"auth_id", "auth_user_id", "tokenable_id", "token_id", "pin_id", "token_name", "secret_name",
		"account_sid", "message_sid", "token_url", "auth_url", "authorization_url", "call_sid",
		"tokenizer", "stop_token",
	}
	// markNames are the names of a mark in the text of a language model, for example "<|endoftext|>".
	markNames = []string{"eos_token", "bos_token", "pad_token"}
	// wordNames are the names of a way to log in. The value is a usual word, for example
	// "form_login", or a list of them.
	wordNames = []string{"authenticator", "authenticators"}
	// checks are the values of "cvc_check", the name that a card service uses for the check of a
	// code. "password_check" is a password.
	checks = []string{"pass", "fail", "unavailable", "unchecked"}
	// selectedWords and selectedParts are the words of a value that a person selects or types. It
	// does not look random. The parts match only a whole part of the name.
	selectedWords = tableOf([]string{
		"password", "passwd", "pwd", "passphrase", "passcode", "contrase", "secret", "cvv", "cvc", "code_",
	})
	selectedParts = []string{"pass", "dbpass", "pin", "otp", "totp", "nip", "clave", "senha", "mdp"}
	// appWords are the words before "_app" in the name of an app, for example "oauth_app".
	// "password_app" is a password.
	appWords = []string{"auth", "oauth", "oauth2", "session", "authentication", "authorization"}
	// validationRules are the names of the validation rules of a web framework, for example
	// "required|min:8".
	validationRules = []string{
		"required", "required_if", "required_unless", "required_with", "required_without", "nullable",
		"sometimes", "present", "filled", "prohibited", "bail", "string", "integer", "numeric",
		"boolean", "array", "date", "json", "file", "digits", "digits_between", "min", "max", "size",
		"between", "confirmed", "same", "different", "regex", "in", "not_in", "exists", "unique",
		"email", "url", "uuid", "ulid", "alpha", "alpha_num", "alpha_dash", "lowercase", "uppercase",
		"starts_with", "ends_with", "current_password",
	}
	// stores are the names of a store for the sessions.
	stores = []string{
		"array", "cache", "cookie", "cookies", "database", "db", "dynamodb", "file", "files",
		"memcached", "memory", "mongodb", "mysql", "postgres", "redis", "sqlite",
	}
	// algorithms are the names of an algorithm that have a digit.
	algorithms = []string{
		"argon2", "argon2i", "argon2d", "argon2id", "pbkdf2", "pbkdf2_sha256", "md5", "sha1", "sha256",
		"sha384", "sha512", "sha-256", "sha-512", "hs256", "hs384", "hs512", "rs256", "rs512", "es256",
		"ed25519",
	}
	flags         = []string{"0", "1", "yes", "no", "on", "off", "auto"}
	plainWords    = []string{"", "true", "false", "null"}
	durationUnits = []string{
		"ms", "s", "m", "h", "d", "w", "second", "seconds", "minute", "minutes", "hour", "hours", "day",
		"days",
	}
)

var (
	underscore   = setOf("_")
	dot          = setOf(".")
	wordBorders  = setOf("_.")
	classMarks   = setOf(".\\")
	causeMarks   = setOf("_-.")
	numberChars  = setOf(digitChars + ".")
	dateChars    = setOf(digitChars + "T :.+-ZUC")
	markChars    = setOf(lowerChars + upperChars + "_|/ ")
	ruleChars    = setOf(lowerChars + "_")
	tokenChars   = setOf(alnumChars + "._~+/=|-")
	notAlnum     = alnum.not()
	optionBorder = setOf(",")
	ruleBorder   = setOf("|")
	blanks       = setOf(" ")
)

// usualOf returns the kind of a usual name.
func usualOf(key string) usual {
	name := strings.TrimRightFunc(splitKey(key, true), isNotAlphanumeric)
	if found := usualName(name); found.kind != notUsual {
		return found
	}
	// "session.timeout" is "session_timeout". The dot is not a part of the names of an id.
	if !strings.Contains(name, ".") || strings.ContainsAny(name, "[]") {
		return usual{}
	}
	if found := usualName(strings.ReplaceAll(name, ".", "_")); found.kind != ofID {
		return found
	}
	return usual{}
}

// usualName returns the kind of a name in the form of splitKey.
func usualName(key string) usual {
	before, name := "", key
	if at := strings.LastIndexAny(key, ".[]"); at >= 0 {
		before, name = key[:at+1], key[at+1:]
	}
	found := kindOf(name)
	// "password[login_type]" is a part of a password.
	if found.kind != notUsual && before != "" && isSecretName(before) {
		return usual{}
	}
	return found
}

func kindOf(name string) usual {
	hasTokens := name != "tokens" && hasPart(name, "tokens")
	switch {
	case name == "cvc_check":
		return usual{kind: ofCheck}
	case hasEnd(name, "_usage") || hasEnd(name, "_tokens_details"):
		return usual{kind: ofUsage}
	case hasTokens && (hasEnd(name, "_tokens") || !isSelected(name)):
		if hasPart(name, "reset") && !isSelected(name) {
			return usual{kind: ofForm, form: formTime}
		}
		return usual{kind: ofCount}
	case slices.Contains(markNames, name):
		return usual{kind: ofMark}
	case slices.Contains(wordNames, name):
		return usual{kind: ofWord}
	case slices.Contains(usualNames, name):
		if strings.HasSuffix(name, "id") {
			return usual{kind: ofID}
		}
		return usual{kind: ofText}
	}
	for _, usualEnd := range usualEnds {
		if !hasEnd(name, usualEnd.end) {
			continue
		}
		if usualEnd.isStrict || isSelected(name) {
			return usual{kind: ofForm, form: usualEnd.form}
		}
		return usual{kind: ofText}
	}
	return usual{}
}

func hasPart(name, word string) bool {
	if !strings.Contains(name, word) {
		return false
	}
	for part := range split(name, underscore) {
		if part == word {
			return true
		}
	}
	return false
}

// hasEnd tells if a name ends with the text and has more text before it.
func hasEnd(name, end string) bool {
	start, has := strings.CutSuffix(name, end)
	if !has || start == "" {
		return false
	}
	return end != "_app" || slices.Contains(appWords, lastPart(start, underscore))
}

// isSelected tells if the name is the name of a value that a person selects or types: a password, a
// PIN or a code of one use. A person also selects many secrets.
func isSelected(name string) bool {
	if selectedWords.isIn(name) || strings.HasSuffix(name, "code") {
		return true
	}
	for part := range split(name, underscore) {
		if slices.Contains(selectedParts, trimEnd(part, digits)) {
			return true
		}
	}
	return false
}

// has tells if the value has the form.
func (f form) has(value string) bool {
	if slices.Contains(plainWords, value) {
		return true
	}
	// The longest word is "authentication".
	isWord := len(value) <= len("authentication") && all(value, lowers)
	switch f {
	case formFlag:
		return slices.Contains(flags, value)
	case formNumber:
		return isCount(value)
	case formDate:
		return isDate(value)
	case formTime:
		return isCount(value) || isDuration(value) || isDate(value)
	case formAlgorithm:
		return isWord || isOneOf(value, algorithms...)
	case formStore:
		return slices.Contains(stores, value) || isClass(value)
	case formClass:
		return isWord || isClass(value)
	case formPath:
		return strings.IndexByte("/~.", value[0]) >= 0 && strings.Count(value, "/") > 1 && isReadable(value)
	case formHost:
		return isHost(strings.TrimLeft(value, "."))
	case formVersion:
		return isVersion(strings.TrimPrefix(value, "v"))
	case formColor:
		hex, isColor := strings.CutPrefix(value, "#")
		return isWord || (isColor && (len(hex) == 3 || len(hex) == 6) && all(hex, hexes))
	case formLabel:
		return isWord || (strings.Contains(value, " ") && startsWithCapital(value) && areWords(value))
	case formSentence:
		return isMessage(value) || isShortMessage(value)
	}
	return isWord
}

// hasFields tells if an object has only small numbers, usual words and values of this form, for
// example "password_policy": {"min": 8}.
func (f form) hasFields(value any) bool {
	switch value := value.(type) {
	case nil, bool:
		return true
	case string:
		return f.has(value) || formClass.has(value)
	case []any:
		return !slices.ContainsFunc(value, func(item any) bool { return !f.hasFields(item) })
	}
	if values := objectOf(value); values != nil {
		return values.all(f.hasFields)
	}
	number, isNumber := numberOf(value)
	return isNumber && number.isSmall()
}

// isVersion reads a version with no "v" before it.
func isVersion(value string) bool {
	for number := range split(value, dot) {
		if len(number) > 3 || !areDigits(number) {
			return false
		}
	}
	return true
}

// areWords tells if the text is words with one space between two of them.
func areWords(value string) bool {
	for word := range split(value, blanks) {
		if !areLetters(word) {
			return false
		}
	}
	return true
}

// isDuration tells if the text is a duration such as "6m0s", "1.5s", "20ms" and "7 days".
func isDuration(value string) bool {
	for range 4 {
		size := length(value, numberChars)
		if size == 0 || size > 6 {
			return false
		}
		value = strings.TrimPrefix(value[size:], " ")
		size = length(value, lowers)
		if !slices.Contains(durationUnits, value[:size]) {
			return false
		}
		value = value[size:]
		if value == "" {
			return true
		}
	}
	return false
}

// isMark tells if the text is a mark in the text of a language model: "<|endoftext|>", "</s>" and
// "[PAD]".
func isMark(value string) bool {
	text, has := quotedIn(value, '<', '>')
	if !has {
		text, has = quotedIn(value, '[', ']')
	}
	return has && text != "" && len(text) <= 32 && all(text, markChars) && !isLongToken(text)
}

// isReadable tells if the text has no white space and no random part.
func isReadable(value string) bool { return !hasSpace(value) && !isLongToken(value) }

// isClass tells if the text is the name of a type with its package: "accounts.User" and
// `App\Models\User`.
func isClass(value string) bool {
	if !some(value, classMarks) {
		return false
	}
	for name := range split(value, classMarks) {
		if name == "" || !letters[name[0]] || !all(name, wordChars) {
			return false
		}
	}
	return isReadable(value)
}

// isDate tells if the text is "2026-12-24", also with a time, or the seconds, the milliseconds or the
// microseconds since 1970.
func isDate(value string) bool {
	whole, fraction, hasFraction := strings.Cut(value, ".")
	if areDigits(whole) && (!hasFraction || areDigits(fraction)) {
		return whole[0] == '1' && (len(whole) == 10 || len(whole) == 13 || len(whole) == 16)
	}
	if len(value) < 10 {
		return false
	}
	for i := range 10 {
		if i == 4 || i == 7 {
			if value[i] != '-' {
				return false
			}
		} else if !isDigit(value[i]) {
			return false
		}
	}
	time := value[10:]
	return len(time) <= 30 && (time == "" || time[0] == 'T' || time[0] == ' ') && all(time, dateChars)
}

// isMessage tells if the text is the message or the rule of a validation: a text with 3 or more
// words, or "required|min:8".
func isMessage(value string) bool {
	if hasThreeWords(value) {
		return !isLongToken(value)
	}
	isKnown := false
	for rule := range split(value, ruleBorder) {
		name, options, _ := strings.Cut(rule, ":")
		if name == "" || !all(name, ruleChars) || !areOptions(name, options) {
			return false
		}
		isKnown = isKnown || slices.Contains(validationRules, name)
	}
	return isKnown
}

func hasThreeWords(text string) bool {
	count, inWord := 0, false
	for _, char := range text {
		isSpace := unicode.IsSpace(char)
		if !isSpace && !inWord {
			if count++; count == 3 {
				return true
			}
		}
		inWord = !isSpace
	}
	return false
}

// areOptions tells if the options are the options of a validation rule: "min:8" and
// "same:new_password", and not "in:Verano2026!".
func areOptions(name, options string) bool {
	if name == "regex" {
		return strings.HasPrefix(options, "/")
	}
	for option := range split(options, optionBorder) {
		if some(option, digits) && some(option, letters) {
			return false
		}
	}
	return true
}

// isShortMessage tells if the text is a message of two words: "Too short" and "Session expired.". A
// text with a digit or a symbol can be a password.
func isShortMessage(value string) bool {
	text := strings.TrimSuffix(value, ".")
	return strings.Count(text, " ") == 1 && startsWithCapital(text) && areWords(text) && !isLongToken(text)
}

// isUsualWord tells if the text is one or more usual words: "LOGIN" and "form_login". A random text
// has a digit or a long word.
func isUsualWord(value string) bool {
	if !isWords(value) || some(value, digits) {
		return false
	}
	for word := range split(splitKey(value, true), wordBorders) {
		if len(word) > len("Authenticator") {
			return false
		}
	}
	return true
}

// isCount tells if the text is a number of 12 digits or fewer.
func isCount(value string) bool {
	number := strings.TrimPrefix(value, "-")
	return number != "" && len(number) <= 12 && all(number, numberChars)
}

// changes counts the changes between a letter and a digit in a text.
func changes(text string) int {
	count := 0
	for i := 1; i < len(text); i++ {
		if isDigit(text[i-1]) != isDigit(text[i]) {
			count++
		}
	}
	return count
}

// isLongToken tells if the text has a long part with letters and digits in no order. The name of a
// type, for example "PBKDF2SHA1PasswordHasher", and a UUID do not have one.
func isLongToken(value string) bool {
	if len(value) < 16 {
		return false
	}
	for part := range split(value, notAlnum) {
		if len(part) < 16 {
			continue
		}
		least := 5
		if len(part) >= 32 {
			least = 3
		}
		// In random text, small letters, capitals and digits change at each second character.
		kinds := 0
		for i := 1; i < len(part); i++ {
			if isDigit(part[i-1]) != isDigit(part[i]) || isUpper(part[i-1]) != isUpper(part[i]) {
				kinds++
			}
		}
		if changes(part) >= least || kinds*5 >= len(part)*2 {
			return true
		}
	}
	return false
}

// isWords tells if the text is a name that a person wrote: "site_name", "siteName" and "blue-mug-2".
func isWords(value string) bool {
	if len(value) > maxParent || !some(value, letters) {
		return false
	}
	// Random letters have capitals in no order, so their words are short.
	least := 1
	if some(value, lowers) && some(value, uppers) {
		least = 3
	}
	for word := range split(splitKey(value, true), wordBorders) {
		isNumber := len(word) <= 4 && areDigits(word)
		if !isNumber && (len(word) < least || len(word) > 20 || !all(word, letters)) {
			return false
		}
	}
	return true
}

// isToken tells if the text has the form of a token: no white space, and letters and digits in no
// order. A word with a number, for example "E1001", "HTTP_404" or "v1beta1", is not a token.
func isToken(value string) bool {
	if len(value) < 8 || !some(value, digits) || !some(value, letters) || !all(value, tokenChars) {
		return false
	}
	for part := range split(value, notAlnum) {
		if len(part) >= 6 && changes(part) >= 3 {
			return true
		}
	}
	return false
}

// isCause tells if the text is the cause of an error: two or more words, for example "card_declined"
// and "E_TIMEOUT".
func isCause(value string) bool {
	if len(value) > maxParent || !some(value, causeMarks) {
		return false
	}
	for word := range split(value, causeMarks) {
		if word == "" || !letters[word[0]] || (!all(word[1:], lowers) && !all(word, uppers)) {
			return false
		}
	}
	return true
}
