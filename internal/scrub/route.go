package scrub

import (
	"slices"
	"strings"
	"unicode"
)

// This file reads the parameters of a route. The transaction of an event is often the template of the
// route, for example "POST /password/reset/{token}". So it tells the name of each part of the path.

// A pathPart is what the route tells about a part of a path.
type pathPart uint8

const (
	// anyPart: the route tells nothing.
	anyPart pathPart = iota
	// secretPart: the name of the parameter is a secret name.
	secretPart
	// usualPart: the name tells that a long random value is not a token.
	usualPart
)

// randomNames are the names of a value that is random but opens nothing: the hash of a file, or the name
// of a page.
var randomNames = []string{
	"hash", "sha", "sha1", "sha256", "md5", "checksum", "digest", "etag", "commit", "revision", "slug",
	"filename",
}

var (
	paramMarks = setOf(":?")
	colonMarks = setOf(":")
	queryMarks = setOf("?(")
)

// pathParts returns the kind of each part of the path between two "/". It is nil when the transaction
// is not a template of the path. The app can be in a folder of the host, so the template is the end of
// the path.
func pathParts(transaction, path string, isSecret func(name, before, value string) bool) []pathPart {
	start := strings.IndexByte(transaction, '/')
	if start < 0 {
		return nil
	}
	// A method can be before the template, for example "GET /a".
	method, template := transaction[:start], transaction[start:]
	if !all(strings.TrimRightFunc(method, unicode.IsSpace), uppers) || !strings.ContainsAny(template, "{:<") {
		return nil
	}
	names := strings.Split(strings.Trim(template, "/"), "/")
	values := strings.Split(strings.TrimRight(path, "/"), "/")
	offset := len(values) - len(names)
	if offset < 0 {
		return nil
	}
	parts := make([]pathPart, strings.Count(path, "/")+1)
	before := ""
	for i, name := range names {
		value := values[offset+i]
		parameter, isParameter := parameterOf(name)
		switch {
		case !isParameter && name != value:
			return nil
		case !isParameter:
			before = name
		case isSecret(parameter, before, value):
			parts[offset+i] = secretPart
		case slices.Contains(randomNames, exactKey(parameter)):
			parts[offset+i] = usualPart
		}
	}
	return parts
}

// parameterOf returns the name of a parameter: "{token}" and "{path...}" of net/http, ":token" of many
// routers, "{token:[a-z]+}", "{token?}", "<token>" and "<int:id>".
func parameterOf(part string) (string, bool) {
	if name, has := quotedIn(part, '{', '}'); has {
		return strings.TrimSuffix(firstPart(name, paramMarks), "..."), true
	}
	if name, has := quotedIn(part, '<', '>'); has {
		return lastPart(name, colonMarks), true
	}
	if name, has := strings.CutPrefix(part, ":"); has {
		return firstPart(name, queryMarks), true
	}
	return "", false
}

// firstPart returns the text before the first byte of the set.
func firstPart(text string, s *set) string { return text[:length(text, s.not())] }
