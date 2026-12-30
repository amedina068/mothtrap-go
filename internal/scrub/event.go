package scrub

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// This file has the places of an event in the wire shape (PROTOCOL.md, section 10) and the rules for each place.
// The parts that tell most about the error come first, because the rules have a limit for the work.

// eventFacts are the parts of an event with no free text. They stay when the walk over the event fails.
var eventFacts = []string{
	"timestamp", "level", "platform", "event_id", "release", "dist", "environment", "trace", "modules",
}

// keepFacts removes each part of the event that the rules did not finish.
func keepFacts(event map[string]any) {
	for name := range event {
		if !slices.Contains(eventFacts, name) {
			delete(event, name)
		}
	}
	if event != nil {
		event["message"] = map[string]any{"formatted": filtered}
	}
}

// change puts the result of a rule in place of a value of the object. If the rule fails, the value goes away. An
// object stays an object, because the server ignores a context of another type.
func change(target map[string]any, name string, rule func(value any) any) {
	value, has := target[name]
	if !has {
		return
	}
	defer func() {
		if !hasFailed(recover()) {
			return
		}
		if values, isMap := value.(map[string]any); isMap {
			for key := range values {
				values[key] = filtered
			}
			return
		}
		target[name] = filtered
	}()
	target[name] = rule(known(value))
}

// textOr makes a rule for change from a rule for a text. A value that is not a text gets the rules of deep.
func (r rules) textOr(rule func(text string) (string, bool)) func(any) any {
	return func(value any) any {
		if text, isText := value.(string); isText {
			text, _ = rule(text)
			return text
		}
		return r.deep(value, "", 0)
	}
}

// free is the rule for a text that the app writes, for example the message of an error.
func (r rules) free() func(any) any {
	return r.textOr(func(text string) (string, bool) { return r.text(text, "") })
}

// all is the rule for free data.
func (r rules) all() func(any) any {
	return func(value any) any { return r.deep(value, "", 0) }
}

// objectsIn returns the objects of a list. An item of another type gets the rules for free data.
func (r rules) objectsIn(target map[string]any, name string) []map[string]any {
	var objects []map[string]any
	change(target, name, func(value any) any {
		items, isList := value.([]any)
		if !isList {
			return r.deep(value, "", 0)
		}
		for i, item := range items {
			items[i] = known(item)
			if object, isMap := items[i].(map[string]any); isMap {
				objects = append(objects, object)
			} else {
				items[i] = r.deep(item, "", 0)
			}
		}
		return items
	})
	return objects
}

// within calls the function with the object that has the name. A value of another type gets the rules for free
// data.
func (r rules) within(target map[string]any, name string, read func(object map[string]any)) {
	change(target, name, func(value any) any {
		if object, isMap := value.(map[string]any); isMap {
			read(object)
			return object
		}
		return r.deep(value, "", 0)
	})
}

// maxObjects is the number of objects and lists of an event that the rules read.
const maxObjects = 50_000

// objectLimit is the number of objects and lists that the walk found.
type objectLimit struct{ count int }

// apply puts "[Truncated]" in place of each object and list that is too deep, or that is over the limit of their
// number. So an object that holds itself has an end, and the other functions can walk over an event with no limit.
func (l *objectLimit) apply(value any, depth int) {
	switch value := value.(type) {
	case map[string]any:
		for key, item := range value {
			if items, isList := item.([]map[string]any); isList {
				item = known(items)
				value[key] = item
			}
			if l.isOver(item, depth) {
				value[key] = truncated
			} else {
				l.apply(item, depth+1)
			}
		}
	case []any:
		for i := range value {
			if items, isList := value[i].([]map[string]any); isList {
				value[i] = known(items)
			}
			if l.isOver(value[i], depth) {
				value[i] = truncated
			} else {
				l.apply(value[i], depth+1)
			}
		}
	}
}

func (l *objectLimit) isOver(value any, depth int) bool {
	switch value.(type) {
	case map[string]any, []any:
		l.count++
		return depth >= maxValueDepth || l.count > maxObjects
	}
	return false
}

func (s *Scrubber) scrub(event map[string]any) {
	deadline := time.Now().Add(maxTime)
	new(objectLimit).apply(event, 0)
	r := rules{
		Scrubber: s, budget: &budget{limit: eventLimit, deadline: deadline}, hasEmails: s.mode == serverMode,
	}
	r.within(event, "message", func(message map[string]any) {
		change(message, "formatted", r.free())
		change(message, "template", r.free())
		change(message, "params", r.all())
	})
	exceptions := r.objectsIn(event, "exceptions")
	var frames []map[string]any
	for _, exception := range exceptions {
		change(exception, "message", r.free())
		r.within(exception, "mechanism", func(mechanism map[string]any) { change(mechanism, "data", r.all()) })
		frames = append(frames, r.frames(exception)...)
	}
	r.within(event, "stacktrace", func(trace map[string]any) { frames = append(frames, r.frames(trace)...) })
	// The transaction can be the template of the route.
	transaction, _ := event["transaction"].(string)
	if s.mode != serverMode {
		change(event, "transaction", r.textOr(func(text string) (string, bool) { return r.path(text, "") }))
	}
	r.within(event, "user", r.user)
	r.within(event, "tags", r.tags)
	r.data(event, frames)
	r.within(event, "request", func(request map[string]any) {
		other, body := r.ofInput(), r.ofInput()
		other.budget = &budget{limit: requestLimit, deadline: deadline}
		body.budget = &budget{limit: bodyLimit, deadline: deadline}
		other.request(request, transaction, body)
	})
}

// frames scrubs the source lines of the frames, and returns the frames. data reads their local variables.
func (r rules) frames(trace map[string]any) []map[string]any {
	source := r.ofSource()
	line := source.free()
	frames := r.objectsIn(trace, "frames")
	for _, frame := range frames {
		r.within(frame, "context", func(context map[string]any) {
			change(context, "line", line)
			for _, side := range [...]string{"pre", "post"} {
				change(context, side, source.all())
			}
		})
	}
	return frames
}

// user scrubs the user. The app gives it on purpose, so an email address and a phone number stay. The names of the
// protocol are not secret names, but the app can have a word for one of them, for example "ip_address".
func (r rules) user(user map[string]any) {
	r = r.withEmails()
	r.ofUser = true
	free, id := r.free(), r
	id.isID = true
	goMap(user).each(func(name string, value any) any {
		switch name {
		case "id", "username", "email", "name", "ip_address":
			if r.hasAppWord(name) {
				return filtered
			}
			if name == "id" || name == "username" {
				return id.free()(value)
			}
			return free(value)
		case "data":
			return free(value)
		}
		return r.entry(name, value, "", false, 0)
	})
}

func (r rules) tags(tags map[string]any) {
	// On the server, an email address in a tag always stays, because the search reads it.
	r.hasEmails = r.hasEmails || !r.forSDK()
	goMap(tags).each(func(name string, value any) any { return r.entry(name, value, "", false, 0) })
}

// data scrubs the contexts, the extra data, the breadcrumbs and the local variables, small values first. One
// large value can use the limit of the event. The small values, for example the id of an order, tell most about
// the error.
func (r rules) data(event map[string]any, frames []map[string]any) {
	type part struct {
		size   int
		target map[string]any
		name   string
		rule   func(any) any
	}
	var parts []part
	add := func(target map[string]any, name string, rule func(any) any) {
		if value, has := target[name]; has {
			parts = append(parts, part{size: sizeOf(value), target: target, name: name, rule: rule})
		}
	}
	var contexts, extra map[string]any
	r.within(event, "contexts", func(values map[string]any) {
		contexts = values
		for _, name := range goMap(contexts).keys() {
			add(contexts, name, func(value any) any { return r.context(name, value) })
		}
	})
	r.within(event, "extra", func(values map[string]any) {
		extra = values
		read := r.reader(goMap(extra), "", 1)
		for _, name := range goMap(extra).keys() {
			add(extra, name, func(value any) any { return read(name, value) })
		}
	})
	crumbs := r.objectsIn(event, "breadcrumbs")
	// The last ones tell most about the error.
	for _, crumb := range slices.Backward(crumbs) {
		add(crumb, "data", r.crumb)
		add(crumb, "message", r.free())
	}
	for _, frame := range frames {
		add(frame, "vars", r.all())
	}
	slices.SortStableFunc(parts, func(a, b part) int { return cmp.Compare(a.size, b.size) })
	for _, part := range parts {
		change(part.target, part.name, part.rule)
	}
	for _, values := range [...]map[string]any{contexts, extra} {
		r.hideNames(goMap(values))
	}
}

// context scrubs the fields of a context. If the name of the context is a secret name, no field stays.
func (r rules) context(name string, value any) any {
	fields, isMap := value.(map[string]any)
	if !isMap {
		return r.entry(name, value, "", false, 0)
	}
	if !r.hides(name, value, "", false) && (!r.isRandomName(name, "") || !isRandomValue(value)) {
		return r.under(name).deep(value, name, 0)
	}
	isKept := r.hasAppWord(name)
	for key, value := range fields {
		if !isPlain(value) || isKept {
			fields[key] = filtered
		}
	}
	return fields
}

// crumb scrubs the data of a breadcrumb. It can have the URL and the query of a request.
func (r rules) crumb(value any) any {
	value = r.deep(value, "", 0)
	if data, isMap := value.(map[string]any); isMap {
		for name, rule := range map[string]func(string) (string, bool){
			"url":        func(url string) (string, bool) { return r.ofInput().url(url, "") },
			"http.query": r.ofInput().markedQuery,
		} {
			if text, isText := data[name].(string); isText && text != filtered && text != truncated {
				data[name], _ = rule(text)
			}
		}
	}
	return value
}

// request scrubs the request of a client. The rules for the body have their own limit.
func (r rules) request(request map[string]any, transaction string, body rules) {
	headers, _ := request["headers"].(map[string]any)
	isForm := false
	for name, value := range headers {
		text, isText := value.(string)
		if isText && isSame(name, "content-type") {
			isForm = startsWith(strings.TrimSpace(text), "application/x-www-form-urlencoded")
		}
	}
	change(request, "url", r.textOr(func(url string) (string, bool) { return r.url(url, transaction) }))
	change(request, "query", func(value any) any {
		if query, isText := value.(string); isText {
			query, _ = r.query(query)
			return query
		}
		return r.queryFields(value)
	})
	r.within(request, "headers", r.headers)
	change(request, "env", r.withEmails().fields)
	r.within(request, "cookies", func(cookies map[string]any) {
		for name, value := range cookies {
			cookies[name] = filterLogin(value)
		}
		r.hideNames(goMap(cookies))
	})
	change(request, "body", func(value any) any {
		if text, isText := value.(string); isText {
			return body.body(text, isForm)
		}
		return body.withEmails().fields(value)
	})
}

// headers scrubs the headers. A header with a login or a cookie never keeps its value.
func (r rules) headers(headers map[string]any) {
	others := r.withEmails()
	goMap(headers).each(func(name string, value any) any {
		switch {
		case isOneOf(name, "authorization", "proxy-authorization", "cookie", "set-cookie"):
			return filterLogin(value)
		case isOneOf(name, "referer", "origin"):
			value = r.entry(name, value, "", false, 0)
			if url, isText := value.(string); isText && url != filtered && url != truncated {
				url, _ = r.url(url, "")
				return url
			}
			return value
		}
		return others.entry(name, value, "", false, 0)
	})
	others.hideNames(goMap(headers))
}

// filterLogin filters the value of a cookie, or of a header with a login. Only an empty text stays.
func filterLogin(value any) any {
	if text, isText := value.(string); isText && text == "" {
		return value
	}
	return filtered
}

// sizeOf returns about the number of characters of a value in JSON.
func sizeOf(value any) int {
	switch value := value.(type) {
	case string:
		return len(value) + 2
	case []any:
		size := 2
		for _, item := range value {
			size += sizeOf(item) + 1
		}
		return size
	case map[string]any:
		size := 2
		for key, item := range value {
			size += len(key) + sizeOf(item) + 4
		}
		return size
	}
	return 8
}
