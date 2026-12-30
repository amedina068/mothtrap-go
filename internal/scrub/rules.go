package scrub

import (
	"slices"
	"strings"
	"unicode"
)

// maxValueDepth is the number of objects and lists in each other that the rules read. The stack of a goroutine
// has a limit, and a program cannot recover from its end.
const maxValueDepth = 128

// shortestSecret is the number of bytes of the shortest secret that the rules find in the name of a key.
const shortestSecret = 8

// rules are the rules of the app for one place of an event.
type rules struct {
	*Scrubber
	budget *budget
	// isInput: the value is a parameter, a header or a part of a body. There, "code" is a code of one use, and
	// "key" is a credential.
	isInput bool
	// inAnswer: the value is in an answer or in an error, for example in "response". There, "code" is the
	// cause.
	inAnswer bool
	// inSession: the value is in an object such as "session", at each depth.
	inSession bool
	// ofUser: the value is in the user. The app gives it on purpose.
	ofUser bool
	// isID: the text is an id. Many ids have 13 to 19 digits, as a card has.
	isID bool
	// isSource: the text is a line of the source code of the app.
	isSource bool
	// hasEmails: an email address stays.
	hasEmails bool
	// noRandom: the value is under "key" or "code", and it has no random text at any depth.
	noRandom bool
}

// ofInput returns the same rules for the parameters of a query or a form.
func (r rules) ofInput() rules {
	r.isInput = true
	return r
}

// ofSource returns the rules for a line of source code. There, the value of a key is most times code. In a
// query in a source line, "code" is a code of one use.
func (r rules) ofSource() rules {
	r.isSource, r.isInput = true, true
	return r
}

// withEmails returns the rules for a place where the SDK lets an email address stay.
func (r rules) withEmails() rules {
	r.hasEmails = r.hasEmails || r.forSDK()
	return r
}

// under returns the rules for the value of the object with this name.
func (r rules) under(name string) rules {
	switch answerOf(name) {
	case inAnswer:
		r.inAnswer = true
	case inRequest:
		r.inAnswer = false
	}
	r.inSession = r.inSession || holderOf(name) != ""
	return r
}

// rule returns the rule for a key. parent is the key of the object that has this key, or an empty text.
//
// A word of the app wins over the allow list, and the allow list wins over the default rules.
func (r rules) rule(key, parent string) secret {
	if r.hasAppWord(key) {
		return yes
	}
	found := keyRule(key, parent, r.isInput)
	if r.inSession && isSessionSecret(key) {
		found = yes
	}
	if found == no || (found == unclear && r.inAnswer && isCode(key)) {
		return no
	}
	if len(r.allowed) > 0 && slices.Contains(r.allowed, exactKey(key)) {
		return no
	}
	return found
}

// textRule returns the rule for a key in a text. The rules do not look at the fields of an object that is not
// JSON.
func (r rules) textRule(key string) secret {
	if found := r.rule(key, ""); found != notObject {
		return found
	}
	return yes
}

// isSecretPair tells if the value of a key is a secret.
func (r rules) isSecretPair(key, value string) bool {
	switch r.rule(key, "") {
	case no:
		return false
	case unclear:
		return factsOf(key, "", false).isSecretText(value)
	}
	return true
}

// hasAppWord tells if the key has a word of the app. Such a key has no value that stays.
func (r rules) hasAppWord(key string) bool { return len(r.words) > 0 && hasAppWord(key, r.words) }

// isStrong tells if the key ends with a word such as "password", or with a word of the app.
func (r rules) isStrong(key string) bool { return isStrong(key, r.words) }

// hasStrong tells if the key is sensitive and has a word such as "password".
func (r rules) hasStrong(key string) bool {
	if !hasStrong(key, r.words) {
		return false
	}
	found := r.textRule(key)
	return found == yes || found == unclear
}

// deep applies the key rules to the keys and the text rules to the texts, at all depths. It changes an object
// and a list in place, and returns the new value.
//
// parent is the key that has the value. A list gives its own key to its items.
func (r rules) deep(value any, parent string, depth int) any {
	value = known(value)
	if text, isText := value.(string); isText {
		text, _ = r.text(text, parent)
		return text
	}
	if items, isList := value.([]any); isList {
		if depth >= maxValueDepth {
			return filtered
		}
		for i, item := range items {
			if hasItems(item) && r.budget.isOver(0) {
				items[i] = truncated
				continue
			}
			items[i] = r.deep(item, parent, depth+1)
		}
		return items
	}
	if values := objectOf(value); values != nil {
		if depth >= maxValueDepth {
			return filtered
		}
		values.each(r.reader(values, parent, depth+1))
		r.hideNames(values)
	}
	return value
}

func hasItems(value any) bool {
	if items, isList := value.([]any); isList {
		return len(items) > 0
	}
	values := objectOf(value)
	return values != nil && values.size() > 0
}

// reader returns the rules for each key of an object and its value. After the limit of the event, it is still
// an object with its keys.
func (r rules) reader(values object, parent string, depth int) func(string, any) any {
	isOAuth := !r.isInput && slices.ContainsFunc(oauthNames, values.has)
	hasState := values.has(stateKey)
	return func(key string, value any) any {
		if isOAuth && isCode(key) {
			return r.ofInput().entry(key, value, parent, hasState, depth)
		}
		return r.entry(key, value, parent, hasState, depth)
	}
}

// entry applies the rules to a key with its value. hasState tells that the object also has the key "state". If
// a rule fails, the full value goes away.
func (r rules) entry(key string, value any, parent string, hasState bool, depth int) (out any) {
	defer func() {
		if hasFailed(recover()) {
			out = filtered
		}
	}()
	value = known(value)
	if r.budget.isOver(len(key)) {
		// The rule for the key of a number is fast, so a number does not need the limit.
		if _, isNumber := numberOf(value); !isNumber {
			if isPlain(value) {
				return value
			}
			return truncated
		}
	}
	if r.hides(key, value, parent, hasState) {
		if isPlain(value) && !r.hasAppWord(key) {
			return value
		}
		return filtered
	}
	if !r.noRandom && r.isRandomName(key, parent) {
		if isRandomValue(value) {
			return filtered
		}
		r.noRandom = true
	}
	switch {
	case all(key, digits):
		// A list can be an object with the keys "0", "1" and more.
	case len(key) > maxParent:
		// Each item gets the name of its parent, so a long name is an empty text.
		parent = ""
	default:
		parent = key
	}
	switch value := value.(type) {
	case string:
		// Only JSON text has fields.
		if !strings.Contains(value, "{") {
			return r.deep(value, parent, depth)
		}
	case nil, bool:
		return value
	}
	return r.under(parent).deep(value, parent, depth)
}

// hides tells if the full value of a key goes away.
func (r rules) hides(key string, value any, parent string, hasState bool) bool {
	switch r.rule(key, parent) {
	case no:
		return false
	case unclear:
		return factsOf(key, parent, hasState).holdsSecret(value)
	case notObject:
		return objectOf(value) == nil
	}
	return true
}

// hideNames filters the email addresses in the names of the keys. No value goes away. An SDK keeps them, and only
// the server has a switch for them.
func (r rules) hideNames(values object) {
	if r.mode == hidingMode && !r.hasEmails {
		values.rename(filterEmails)
	}
}

// text applies the text rules to one text. parent is the key that has the text. The second result tells if a
// rule found something.
func (r rules) text(text, parent string) (string, bool) {
	return r.read(text, func() (string, bool) {
		isQuery := !r.isInput && parent != "" && strings.Contains(text, "=") && isRequest(parent) && isPairs(text) &&
			(isInputName(parent) || r.hasSecretCode(text, parent))
		if isQuery {
			return filterText(text, parent, r.ofInput())
		}
		return filterText(text, parent, r)
	})
}

// read applies rules to a text in the limit of the event. If a rule fails, the full text goes away.
func (r rules) read(text string, apply func() (string, bool)) (out string, changed bool) {
	if text == "" {
		return text, false
	}
	isFirst := r.budget != nil && !r.budget.isReading
	if isFirst && !r.budget.start(text) {
		return truncated, true
	}
	defer func() {
		if isFirst {
			r.budget.stop()
		}
		if hasFailed(recover()) {
			out, changed = filtered, true
		}
	}()
	return apply()
}

// hasSecretCode tells if a "code" in the pairs of a query is a code of one use.
func (r rules) hasSecretCode(text, parent string) bool {
	if r.inAnswer {
		return false
	}
	for pair := range strings.SplitSeq(text, "&") {
		key, value, has := strings.Cut(pair, "=")
		if has && isCode(key) && factsOf(key, parent, false).isSecretText(value) {
			return true
		}
	}
	return false
}

// body scrubs a request body that is a text, for example `email=a&password=b`. A JSON object or list gets the
// rules of deep and stays a text. A form body or a text of `k=v&k=v` pairs gets the rules of query. Another
// text gets the text rules only.
//
// A JSON body that is not correct, for example because it is cut, gets filterJSON and then the text rules. A
// correct body also gets these rules on its keys, and the card rule on its numbers.
func (r rules) body(body string, isForm bool) string {
	clean, _ := r.read(body, func() (string, bool) {
		c := cleaner{text: body}
		c.apply(func(body string) (string, bool) { return r.serverBody(body, isForm) })
		c.apply(r.urlBody)
		return c.text, c.changed
	})
	return clean
}

// serverBody applies the rules of the server to a body that is a text.
func (r rules) serverBody(body string, isForm bool) (string, bool) {
	start := strings.TrimLeftFunc(body, unicode.IsSpace)
	if start != "" && jsonOpens[start[0]] && !strings.HasPrefix(start, filtered) {
		value, isValid := decodeJSON(body)
		if !isValid {
			c := cleaner{text: body}
			c.apply(func(text string) (string, bool) { return filterJSON(text, "", true, 0, r) })
			c.apply(func(text string) (string, bool) { return r.text(text, "") })
			return c.text, c.changed
		}
		text := encodeJSON(r.keysAndNumbers(r.deep(value, "", 0), ""))
		if strings.Contains(text, "PRIVATE KEY") {
			// The body can have each line of a private key in its own string.
			text, _ = filterPrivateKeys(text)
		}
		return text, true
	}
	if isForm || isPairs(body) {
		return r.query(body)
	}
	return r.text(body, "")
}

// fields scrubs a query, a body or the variables of a request that the framework read. A client can send a
// token with the content type of a form. The framework then reads it as a key.
func (r rules) fields(value any) any { return r.keysAndNumbers(r.deep(value, "", 0), "") }

// keysAndNumbers applies the text rules to each key and the card rule to each number. So a token as a key does
// not stay. parent is the key that has the value.
func (r rules) keysAndNumbers(value any, parent string) any {
	if items, isList := value.([]any); isList {
		for i, item := range items {
			items[i] = r.keysAndNumbers(item, parent)
		}
		return items
	}
	if values := objectOf(value); values != nil {
		values.each(func(key string, value any) any { return r.keysAndNumbers(value, key) })
		values.rename(func(key string) (string, bool) { return r.text(key, "") })
		return value
	}
	if n, isNumber := numberOf(value); isNumber {
		if _, hasCard := filterCards(n.text, isPhoneID(parent), false); hasCard {
			return filtered
		}
	}
	return value
}

// queryFields scrubs a query that is an object. Its values are often a part of a text, so a value with a secret
// goes away completely.
func (r rules) queryFields(value any) any {
	return r.encodedFields(whole(value, r.fields(clone(value))))
}

// clone copies the objects and the lists of a value.
func clone(value any) any {
	switch value := known(value).(type) {
	case []any:
		items := make([]any, len(value))
		for i, item := range value {
			items[i] = clone(item)
		}
		return items
	case map[string]any:
		values := make(map[string]any, len(value))
		for key, item := range value {
			values[key] = clone(item)
		}
		return values
	default:
		return value
	}
}

// whole returns the clean value, with "[Filtered]" in place of each text that changed.
func whole(value, clean any) any {
	switch clean := clean.(type) {
	case []any:
		items, _ := value.([]any)
		for i, item := range clean {
			if i < len(items) {
				clean[i] = whole(items[i], item)
			}
		}
	case map[string]any:
		values, _ := value.(map[string]any)
		for key, item := range clean {
			// A key with a new name had a secret in it.
			clean[key] = whole(values[key], item)
		}
	case string:
		if clean != truncated && value != any(clean) {
			return filtered
		}
	}
	return clean
}

// url applies the rules of query to the query of a URL. Before the query, the login of the user info, the
// parameters of the route with a secret name and the parts that are like a token become "[Filtered]", and the
// text rules apply to each part of the path. The rules also apply to a fragment with a path or with parameters.
//
// transaction can be the template of the route.
func (r rules) url(url, transaction string) (string, bool) {
	return r.read(url, func() (string, bool) {
		c := cleaner{text: url}
		if r.forSDK() {
			// This rule needs the full URL.
			c.apply(filterWebhooks)
		}
		c.apply(func(url string) (string, bool) {
			query := strings.IndexByte(url, '?') + 1
			if query == 0 {
				query = len(url)
			}
			return r.longPassword(url, query)
		})
		c.apply(func(url string) (string, bool) {
			rest, fragment, has := strings.Cut(url, "#")
			if !has {
				return r.pathAndQuery(url, transaction)
			}
			rest, isNew := r.pathAndQuery(rest, transaction)
			fragment, isNewFragment := r.fragment(fragment)
			return rest + "#" + fragment, isNew || isNewFragment
		})
		return c.text, c.changed
	})
}

// pathAndQuery scrubs a URL with no fragment, or a fragment with a path. The two have the same rules.
func (r rules) pathAndQuery(url, transaction string) (string, bool) {
	path, query, has := strings.Cut(url, "?")
	path, isNew := r.path(path, transaction)
	if !has {
		return path, isNew
	}
	query, isNewQuery := r.query(query)
	return path + "?" + query, isNew || isNewQuery
}

// path scrubs a URL with no query: the scheme, the host and the path.
func (r rules) path(url, transaction string) (string, bool) {
	return r.read(url, func() (string, bool) {
		r := r.ofInput()
		host := pathStart(url)
		kinds := pathParts(transaction, url[host:], func(name, before, value string) bool {
			return r.hasAppWord(name) || isSecretPart(name, before, value, r.rule(name, before))
		})
		kindOf := func(index int) pathPart {
			if index < len(kinds) {
				return kinds[index]
			}
			return anyPart
		}
		c := cleaner{text: url}
		if slices.Contains(kinds, secretPart) {
			c.apply(func(url string) (string, bool) {
				return eachPart(url, func(index int, part string) string {
					if kindOf(index) == secretPart && !isPlainText(part) {
						return filtered
					}
					return part
				})
			})
		}
		// The rules for a text read the full URL, for example its login.
		c.apply(func(url string) (string, bool) { return r.text(url, "") })
		c.apply(func(url string) (string, bool) {
			return eachPart(url, func(index int, part string) string {
				if isTokenLike(part) && kindOf(index) != usualPart {
					return filtered
				}
				part, _ = r.text(part, "")
				return part
			})
		})
		return c.text, c.changed
	})
}

// eachPart changes the parts of the path of a URL.
func eachPart(url string, change func(index int, part string) string) (string, bool) {
	start := pathStart(url)
	parts := strings.Split(url[start:], "/")
	changed := false
	for i, part := range parts {
		parts[i] = change(i, part)
		changed = changed || parts[i] != part
	}
	if !changed {
		return url, false
	}
	return url[:start] + strings.Join(parts, "/"), true
}

// fragment scrubs the fragment of a URL. It can have a route of the page (`#/reset?token=x`) or parameters
// (`#access_token=x`).
func (r rules) fragment(fragment string) (string, bool) {
	switch {
	case strings.Contains(fragment, "?") || strings.HasPrefix(fragment, "/") || strings.HasPrefix(fragment, "!"):
		return r.pathAndQuery(fragment, "")
	case strings.Contains(fragment, "="):
		return r.query(fragment)
	}
	return r.ofInput().text(fragment, "")
}

// markedQuery scrubs a query that can start with "?".
func (r rules) markedQuery(query string) (string, bool) {
	rest, has := strings.CutPrefix(query, "?")
	if !has {
		return r.query(query)
	}
	rest, changed := r.query(rest)
	return "?" + rest, changed
}

// query applies the key rules to the names and the text rules to the values of `k=v` pairs.
func (r rules) query(query string) (string, bool) {
	return r.read(query, func() (string, bool) {
		c := cleaner{text: query}
		if r.forSDK() {
			// "&amp;" also divides the parameters of a webhook, so this rule needs the full query.
			c.apply(filterWebhooks)
		}
		c.apply(func(query string) (string, bool) { return r.longPassword(query, 0) })
		c.apply(func(query string) (string, bool) {
			pairs := strings.Split(query, "&")
			changed := false
			for i, pair := range pairs {
				clean, isNew := r.ofInput().pair(pair)
				pairs[i] = clean
				changed = changed || isNew
			}
			if !changed {
				return query, false
			}
			return strings.Join(pairs, "&"), true
		})
		return c.text, c.changed
	})
}

// pair scrubs one pair of a query.
func (r rules) pair(pair string) (string, bool) {
	key, value, hasValue := strings.Cut(pair, "=")
	if !hasValue && r.forSDK() {
		// A query with no "=" is a text.
		return r.text(pair, "")
	}
	name, changed := key, false
	decoded := decodeForm(key)
	switch {
	case !r.forSDK():
		if !r.hasEmails {
			name, changed = filterEmails(key)
		}
	case len(decoded) >= shortestSecret:
		// The key can be a token, or a URL with a login.
		if clean, _ := r.text(decoded, ""); clean != decoded {
			changed = true
			name = filtered
			if clean, isNew := r.text(key, ""); isNew {
				name = clean
			}
		}
	}
	if (!isPlainText(value) || r.hasAppWord(decoded)) && r.isSecretPair(decoded, value) {
		return name + "=" + filtered, changed || !hasValue || value != filtered
	}
	if !hasValue {
		return name, changed
	}
	if text, isNew := r.text(value, ""); isNew {
		return name + "=" + text, true
	}
	if r.isEncodedSecret(value) {
		return name + "=" + filtered, true
	}
	return name + "=" + value, changed
}

// isEncodedSecret tells if a percent-encoded value has a secret after the decode, for example
// "Bearer%20abc.def-123456" or the login of a URL.
func (r rules) isEncodedSecret(value string) bool {
	if !strings.ContainsAny(value, "%+") {
		return false
	}
	decoded := decodeForm(value)
	if decoded == value {
		return false
	}
	_, isSecret := r.text(decoded, "")
	return isSecret
}

// longPassword filters a password that has "&" or "#" and then an "@": `password=a&b#c@db.test`. The pairs
// start at the index. The password goes to the end of the part with the last "@".
func (r rules) longPassword(text string, start int) (string, bool) {
	last := strings.LastIndexByte(text, '@')
	if last < 0 {
		return text, false
	}
	for pair := range strings.SplitSeq(text[start:], "&") {
		end := start + len(pair)
		name, value, has := strings.Cut(pair, "=")
		start = end + 1
		if !has || !isPassword(name) || isPlainText(value) || !r.ofInput().isSecretPair(decodeForm(name), value) {
			continue
		}
		at := end - len(value)
		if last < at || (last <= end && !strings.Contains(value, "#")) {
			break
		}
		rest := ""
		if next := strings.IndexAny(text[last:], "&#"); next >= 0 {
			rest = text[last+next:]
		}
		return text[:at] + filtered + rest, true
	}
	return text, false
}

// decodeForm decodes a name or a value of a form. "+" is a space.
func decodeForm(text string) string {
	if !strings.ContainsAny(text, "%+") {
		return text
	}
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		char := text[i]
		if char == '+' {
			char = ' '
		} else if char == '%' {
			if code := hexAt(text, i+1); code != none {
				char = byte(code)
				i += 2
			}
		}
		out = append(out, char)
	}
	// A byte that is not a part of a character becomes U+FFFD.
	return string([]rune(string(out)))
}

// isPairs tells if the text is `k=v` pairs with "&" between them. Each key is not empty and has no white
// space.
func isPairs(text string) bool {
	for pair := range strings.SplitSeq(text, "&") {
		key, _, has := strings.Cut(pair, "=")
		if !has || key == "" || hasSpace(key) {
			return false
		}
	}
	return true
}

// isPlain tells if a value is never a secret: nil, true, false and an empty value.
func isPlain(value any) bool {
	switch value := value.(type) {
	case nil, bool:
		return true
	case string:
		return isPlainText(value)
	case []any:
		return len(value) == 0
	}
	values := objectOf(value)
	if values == nil {
		// A nil map has no object.
		empty, isMap := value.(map[string]any)
		return isMap && len(empty) == 0
	}
	return values.size() == 0
}
