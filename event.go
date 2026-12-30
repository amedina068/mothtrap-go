package mothtrap

import (
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// Event is an event in the form of the protocol: maps, lists, texts, numbers and booleans. For
// example, event["level"] is a text, and event["tags"] is a map[string]any.
type Event map[string]any

// Hint has the source of an event or of a breadcrumb, for the hooks.
type Hint struct {
	// Error is the error of the event.
	Error error
	// PanicValue is the value of the panic.
	PanicValue any
	// LogRecord is the log record of NewSlogHandler.
	LogRecord *slog.Record
	// Context is the context of the capture call. It can be nil.
	Context context.Context //nolint:containedctx // A hook has no context argument.
}

// User is the user of the next events. Each field that you set goes out, except a credential.
type User struct {
	ID        string
	Email     string
	Username  string
	Name      string
	IPAddress string
	// Data has more fields, for example the plan of the user.
	Data map[string]any
}

// Breadcrumb is a step before an error.
type Breadcrumb struct {
	// Type is default, http, navigation, query, error, user or debug. The default is "default".
	Type string
	// Category is a short name of the source, for example "payment".
	Category string
	Message  string
	// Level is LevelInfo by default.
	Level Level
	Data  map[string]any
	// Timestamp is the current time by default.
	Timestamp time.Time
}

// The values of mechanism.type.
const (
	mechanismGeneric = "generic"
	mechanismPanic   = "panic"
	mechanismSlog    = "slog"
)

const (
	maxCategory    = 64
	maxTagName     = 64
	maxTag         = 200
	maxTags        = 200
	maxTransaction = 200
	maxLogger      = 64
	maxFingerprint = 32
	maxPart        = 200
	maxURL         = 2048
	maxQuery       = 8192
	maxFrames      = newestFrames + oldestFrames
	lastSteps      = 10
)

var breadcrumbTypes = []string{
	"default", "http", "navigation", "query", "error", "user", "debug",
}

func (u User) isZero() bool {
	return u.ID == "" && u.Email == "" && u.Username == "" && u.Name == "" && u.IPAddress == "" && len(u.Data) == 0
}

// wire gives the user the form of the protocol, with no empty field.
func (u User) wire(calls *appCalls) map[string]any {
	out := map[string]any{}
	for name, value := range map[string]string{
		"id": u.ID, "email": u.Email, "username": u.Username, "name": u.Name, "ip_address": u.IPAddress,
	} {
		if value != "" {
			out[name] = cutForScrub(value, userLimits[name])
		}
	}
	if len(u.Data) > 0 {
		out["data"] = serializeMap(u.Data, 3, calls)
	}
	return out
}

var userLimits = map[string]int{"id": 128, "username": 128, "email": 256, "name": 256, "ip_address": 45}

func (b *Breadcrumb) wire(calls *appCalls) map[string]any {
	moment := b.Timestamp
	if moment.IsZero() {
		moment = time.Now()
	}
	kind := b.Type
	if !slices.Contains(breadcrumbTypes, kind) {
		kind = "default"
	}
	out := map[string]any{
		"timestamp": formatTime(moment), "type": kind, "level": string(normalizeLevel(b.Level, LevelInfo)),
	}
	if b.Category != "" {
		out["category"] = cutForScrub(b.Category, maxCategory)
	}
	if b.Message != "" {
		out["message"] = cutForScrub(b.Message, maxMessage)
	}
	if len(b.Data) > 0 {
		out["data"] = serializeMap(b.Data, 3, calls)
	}
	return out
}

var placeholder = regexp.MustCompile(`\{([A-Za-z0-9_.]+)\}`)

// fillTemplate puts the parameters into a template such as "The order {order} failed.". It also
// gives the values in the order of the template.
func fillTemplate(template string, params map[string]any) (text string, used []any) {
	text = placeholder.ReplaceAllStringFunc(template, func(match string) string {
		value, found := params[match[1:len(match)-1]]
		if !found {
			return match
		}
		used = append(used, value)
		return plainText(value)
	})
	return text, used
}

// plainText gives the text of a plain value.
func plainText(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case string:
		return typed
	case bool:
		return strconv.FormatBool(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'g', -1, 64)
	default:
		return valueText(value, &appCalls{})
	}
}

// structure copies an event of the app into plain values. Its limits leave room for the frames
// and the messages. limitEvent then applies the limit of each field.
func structure(event Event, calls *appCalls) Event {
	s := newSerializer(12, calls)
	s.maxText, s.maxKeys, s.maxNodes = maxQuery, 500, 50_000
	plain, _ := s.value(map[string]any(event), 1).(map[string]any)
	return plain
}

// limitEvent applies the limits of PROTOCOL.md, sections 9 and 10, to an event with plain values.
// The SDK calls it two times: before the scrubber with a margin, and after it with cut.
func limitEvent(event Event, limit func(string, int) string) {
	limitTexts(event, limit, map[string]int{
		"transaction": maxTransaction, "logger": maxLogger, "environment": 64, "release": 200,
		"dist": 64, "server_name": 256,
	})
	free := func(value any, depth int) any { return serializeWith(value, depth, &appCalls{}, limit) }
	if extra, found := event["extra"]; found {
		event["extra"] = asObject(free(extra, maxDepth))
	}
	if contexts, ok := event["contexts"].(map[string]any); ok {
		event["contexts"] = limitContexts(contexts, free, limit)
	} else {
		delete(event, "contexts")
	}
	limitTags(event, limit)
	limitFingerprint(event)
	limitUser(event, free, limit)
	limitMessage(event, free, limit)
	limitExceptions(event, free, limit)
	limitBreadcrumbs(event, free, limit)
	limitRequest(event, free, limit)
}

type freeForm func(value any, depth int) any

func limitTexts(object map[string]any, limit func(string, int) string, limits map[string]int) {
	for name, most := range limits {
		value, found := object[name]
		if !found {
			continue
		}
		if text, ok := value.(string); ok && text != "" {
			object[name] = limit(text, most)
		} else {
			delete(object, name)
		}
	}
}

func limitContexts(contexts map[string]any, free freeForm, limit func(string, int) string) map[string]any {
	out := make(map[string]any, len(contexts))
	for name, value := range contexts {
		if _, ok := value.(map[string]any); ok && len(out) < maxKeys {
			out[limit(name, maxName)] = asObject(free(value, maxDepth-1))
		}
	}
	return out
}

func limitTags(event Event, limit func(string, int) string) {
	tags, ok := event["tags"].(map[string]any)
	if !ok {
		delete(event, "tags")
		return
	}
	out := make(map[string]any, min(len(tags), maxTags))
	for name, value := range tags {
		if name == "" || len([]rune(name)) > maxTagName || len(out) >= maxTags {
			continue
		}
		switch value.(type) {
		case string, bool, int64, float64:
			out[name] = limit(plainText(value), maxTag)
		default:
		}
	}
	event["tags"] = out
	if len(out) == 0 {
		delete(event, "tags")
	}
}

func limitFingerprint(event Event) {
	given, ok := event["fingerprint"].([]any)
	parts := make([]any, 0, len(given))
	for _, part := range given {
		if text, isText := part.(string); isText && len(parts) < maxFingerprint {
			parts = append(parts, cut(text, maxPart))
		}
	}
	if !ok || len(parts) == 0 {
		delete(event, "fingerprint")
		return
	}
	event["fingerprint"] = parts
}

func limitUser(event Event, free freeForm, limit func(string, int) string) {
	user, ok := event["user"].(map[string]any)
	if !ok {
		delete(event, "user")
		return
	}
	if number, isNumber := user["id"].(int64); isNumber {
		user["id"] = strconv.FormatInt(number, 10)
	}
	limitTexts(user, limit, userLimits)
	if user["ip_address"] == filtered {
		// The app has "ip_address" in ScrubFields. The server reads only an address.
		delete(user, "ip_address")
	}
	if data, found := user["data"]; found {
		user["data"] = asObject(free(data, 3))
	}
	if len(user) == 0 {
		delete(event, "user")
	}
}

func limitMessage(event Event, free freeForm, limit func(string, int) string) {
	message, ok := event["message"].(map[string]any)
	if text, isText := event["message"].(string); isText {
		message, ok = map[string]any{"formatted": text}, true
	}
	if !ok {
		delete(event, "message")
		return
	}
	limitTexts(message, limit, map[string]int{"formatted": maxMessage, "template": maxMessage})
	if message["formatted"] == nil {
		// The protocol needs this field, also for a log line with no text.
		message["formatted"], _ = message["template"].(string)
	}
	if params, found := message["params"]; found {
		message["params"] = free(params, 3)
	}
	event["message"] = message
}

func limitExceptions(event Event, free freeForm, limit func(string, int) string) {
	if stack, ok := event["stacktrace"].(map[string]any); ok {
		limitFrames(stack, free, limit)
	} else {
		delete(event, "stacktrace")
	}
	exceptions, ok := event["exceptions"].([]any)
	if !ok {
		delete(event, "exceptions")
		return
	}
	out := make([]any, 0, len(exceptions))
	for _, item := range exceptions[:min(len(exceptions), maxExceptions)] {
		exception, isObject := item.(map[string]any)
		if !isObject {
			continue
		}
		limitTexts(exception, limit, map[string]int{"type": maxType, "message": maxMessage, "module": maxModule})
		if how, isMechanism := exception["mechanism"].(map[string]any); isMechanism {
			limitTexts(how, limit, map[string]int{"type": 64, "source": 64})
			if how["type"] == nil {
				how["type"] = mechanismGeneric
			}
		}
		if exception["type"] == nil && exception["message"] == nil {
			// The protocol needs one of the two fields.
			exception["type"] = "error"
		}
		limitFrames(exception, free, limit)
		out = append(out, exception)
	}
	event["exceptions"] = out
	if len(out) == 0 {
		delete(event, "exceptions")
	}
}

func limitFrames(owner map[string]any, free freeForm, limit func(string, int) string) {
	frames, ok := owner["frames"].([]any)
	if !ok {
		delete(owner, "frames")
		return
	}
	if len(frames) > maxFrames {
		frames = slices.Concat(frames[:newestFrames], frames[len(frames)-oldestFrames:])
	}
	out := make([]any, 0, len(frames))
	for _, item := range frames {
		found, isObject := item.(map[string]any)
		if !isObject {
			continue
		}
		limitTexts(found, limit, map[string]int{
			"function": maxFunction, "module": maxModule, "file": maxFile, "abs_path": maxFile,
		})
		if source, isSource := found["context"].(map[string]any); isSource {
			for name, value := range source {
				source[name] = free(value, 2)
			}
		}
		if variables, isFound := found["vars"]; isFound {
			found["vars"] = asObject(free(variables, 3))
		}
		out = append(out, found)
	}
	owner["frames"] = out
}

func limitBreadcrumbs(event Event, free freeForm, limit func(string, int) string) {
	crumbs, ok := event["breadcrumbs"].([]any)
	if !ok {
		delete(event, "breadcrumbs")
		return
	}
	out := make([]any, 0, min(len(crumbs), maxBreadcrumbs))
	for _, item := range crumbs[max(0, len(crumbs)-maxBreadcrumbs):] {
		crumb, isObject := item.(map[string]any)
		if !isObject || crumb["timestamp"] == nil {
			continue
		}
		limitTexts(crumb, limit, map[string]int{"message": maxMessage, "category": maxCategory})
		if data, found := crumb["data"]; found {
			crumb["data"] = asObject(free(data, 3))
		}
		out = append(out, crumb)
	}
	event["breadcrumbs"] = out
}

func limitRequest(event Event, free freeForm, limit func(string, int) string) {
	request, ok := event["request"].(map[string]any)
	if !ok {
		delete(event, "request")
		return
	}
	limitTexts(request, limit, map[string]int{"url": maxURL, "method": 16})
	for _, name := range []string{"query", "headers", "body", "env", "cookies"} {
		value, found := request[name]
		if !found {
			continue
		}
		switch text, isText := value.(string); {
		case isText && name == "query":
			request[name] = limit(text, maxQuery)
		case isText && name == "body":
			request[name] = limit(text, largeBody)
		default:
			request[name] = free(value, maxDepth)
		}
	}
}
