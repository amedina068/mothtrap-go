package scrub

import (
	"slices"
	"strings"
)

// facts is what a key with the rule unclear tells about its value. The rules read the key one time,
// and then each item of a long list needs only these facts.
type facts struct {
	usual usual
	// isLong: the key is longer than each usual key, so its value is a secret.
	isLong       bool
	inValidation bool
	inMessages   bool
	isCode       bool
	inInput      bool
	// isHolder: the rules look at the fields of an object with this name.
	isHolder bool
	// hasState: the object also has "state", as the answer of an OAuth server has.
	hasState bool
}

func factsOf(key, parent string, hasState bool) facts {
	isLong := len(key) > maxKey
	if isLong {
		key, parent = "", ""
	}
	return facts{
		usual:        usualOf(key),
		isLong:       isLong,
		inValidation: isUnder(key, parent, validations),
		inMessages:   isUnder(key, parent, messageNames),
		isCode:       isCode(key),
		inInput:      isInputName(parent),
		isHolder:     holderOf(key) != "",
		hasState:     hasState,
	}
}

// isSecretText tells if a text or a number is a secret.
func (f facts) isSecretText(value string) bool {
	if f.isLong {
		return true
	}
	if f.inValidation && (isMessage(value) || (f.inMessages && isShortMessage(value))) {
		return false
	}
	switch f.usual.kind {
	case ofID:
		return false
	case ofCount, ofUsage:
		return !isCount(value)
	case ofWord:
		return !isUsualWord(value)
	case ofMark:
		return !isMark(value) && !isUsualWord(value)
	case ofCheck:
		return !slices.Contains(checks, value)
	case ofText:
		return isLongToken(value)
	case ofForm:
		return !f.usual.form.has(value)
	}
	switch {
	case f.inValidation:
		return true
	case !f.isCode:
		return isToken(value)
	case f.hasState:
		return true
	case f.inInput:
		return !isCause(value)
	}
	// A code of one use, or a token.
	return (len(value) >= 4 && len(value) <= 8 && areDigits(value)) || isToken(value)
}

// isSecretObject tells if an object is a secret. isKnown is false when the rules must read the object.
func (f facts) isSecretObject() (isSecret, isKnown bool) {
	switch {
	case f.isLong:
		return true, true
	case f.isHolder:
		// The rules read the fields of "session_store": {"driver": "redis"}.
		return false, true
	}
	switch f.usual.kind {
	case ofUsage, ofForm:
		return false, false
	case ofCount, ofWord, ofMark, ofCheck:
		return true, true
	case ofID, ofText:
		return false, true
	}
	if f.isCode {
		return f.inInput, true
	}
	return f.inValidation, true
}

// holdsSecret tells if a value is a secret. In a list, each item counts.
func (f facts) holdsSecret(value any) bool {
	switch value := value.(type) {
	case nil, bool:
		return false
	case string:
		return f.isSecretText(value)
	case []any:
		// The list lost items, and one of them can be a secret.
		isCut := len(value) > 0 && isNote(value[len(value)-1])
		return (isCut && f.usual.kind != ofID) || slices.ContainsFunc(value, f.holdsSecret)
	}
	values := objectOf(value)
	if values == nil {
		number, isNumber := numberOf(value)
		return !isNumber || f.isSecretText(number.text)
	}
	if isSecret, isKnown := f.isSecretObject(); isKnown {
		return isSecret
	}
	// The rules below read each field, and the event can have lost the one that is a secret.
	if hasNote(value) {
		return true
	}
	if f.usual.kind == ofForm {
		return !f.usual.form.hasFields(value)
	}
	return !hasOnlyNumbers(value)
}

// isNote tells if the value is the note of a list or an object that lost items.
func isNote(value any) bool {
	text, isText := value.(string)
	if !isText {
		return false
	}
	if text == truncated {
		return true
	}
	if count, has := strings.CutSuffix(text, " more items are not shown"); has {
		return areDigits(count)
	}
	text, has := quotedIn(text, '[', ']')
	if !has {
		return false
	}
	count, has := strings.CutSuffix(text, " more items")
	if !has {
		count, has = strings.CutSuffix(text, " more keys")
	}
	return has && areDigits(count)
}

// hasNote tells if a value has a note, at all depths.
func hasNote(value any) bool {
	if items, isList := value.([]any); isList {
		return slices.ContainsFunc(items, hasNote)
	}
	if values := objectOf(value); values != nil {
		return !values.all(func(item any) bool { return !hasNote(item) })
	}
	return isNote(value)
}

// hasOnlyNumbers tells if a value is a number or an object of numbers, at all depths.
func hasOnlyNumbers(value any) bool {
	switch value.(type) {
	case nil:
		return true
	case bool, string, []any:
		return false
	}
	if values := objectOf(value); values != nil {
		return values.all(hasOnlyNumbers)
	}
	return true
}

// isSecretPart tells if the value of a parameter of a route is a secret. before is the part of the
// path before it.
func isSecretPart(name, before, value string, rule secret) bool {
	exact := exactKey(name)
	isID := areDigits(value)
	switch rule {
	case no:
		return false
	case unclear:
		return factsOf(name, before, false).isSecretText(value)
	case yes:
		// "/pins/44" is a pin on a map, and "/unlock/4821" is a secret.
		return exact != "pin" || !isSame(before, "pins") || !isID
	}
	if isID && (exact == "session" || exact == "key") {
		// The id of a record: "/courses/12/sessions/88".
		return false
	}
	return exact != "key" || !isWords(value)
}
