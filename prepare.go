package mothtrap

import (
	"reflect"
	"strings"
)

// prepare adds the data of the scopes, applies the limits, the scrubber and BeforeSend, and gives
// the event as JSON. It gives nil when the event does not go out.
func (c *client) prepare(event Event, values *snapshot, d *draft, hint *Hint, calls *appCalls) []byte {
	c.addScope(event, values, calls)
	c.addErrorFields(event, d, calls)
	limitEvent(event, cutForScrub)
	if !c.options.DisableScrub {
		c.scrubber.Event(event)
	}
	limitEvent(event, cut)
	if hook := c.options.BeforeSend; hook != nil {
		var changed Event
		if !safely(func() { changed = hook(event, hint) }) {
			// The hook can be the code that removes private data, so the event does not go out.
			c.log.problem("BeforeSend had a panic. The SDK dropped the event.")
			return nil
		}
		if changed == nil {
			c.log.lost("the option BeforeSend", 1)
			return nil
		}
		event = structure(changed, calls)
		limitEvent(event, cut)
	}
	return c.fit(event)
}

// addScope adds the data of the global scope and of the scope of the context. The data of the
// capture call itself wins, except for the level and the contexts.
func (c *client) addScope(event Event, values *snapshot, calls *appCalls) {
	tags := map[string]any{}
	for name, value := range c.options.Tags {
		tags[name] = value
	}
	for name, value := range values.tags {
		tags[name] = value
	}
	event["tags"] = merge(tags, event["tags"])
	if extra := merge(cloneMap(values.extra), event["extra"]); len(extra) > 0 {
		event["extra"] = extra
	}
	contexts, _ := event["contexts"].(map[string]any)
	for name, value := range values.contexts {
		contexts[name] = cloneMap(value)
	}
	if event["fingerprint"] == nil && len(values.fingerprint) > 0 {
		parts := make([]any, len(values.fingerprint))
		for index, part := range values.fingerprint {
			parts[index] = part
		}
		event["fingerprint"] = parts
	}
	if values.level != "" {
		event["level"] = string(values.level)
	}
	if event["transaction"] == nil {
		if name := values.findTransaction(); name != "" {
			event["transaction"] = name
		}
	}
	c.addBreadcrumbs(event, values)
	c.addUser(event, values, calls)
	if values.request != nil && event["request"] == nil {
		event["request"] = values.request.wire(c.options.RequestBody, calls)
		if values.request.trace != nil && event["trace"] == nil {
			event["trace"] = cloneMap(values.request.trace)
		}
	}
}

// merge adds the fields of the second object to the first one. The second one wins.
func merge(base map[string]any, own any) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	if fields, ok := own.(map[string]any); ok {
		for name, value := range fields {
			base[name] = value
		}
	}
	return base
}

func (c *client) addBreadcrumbs(event Event, values *snapshot) {
	own, _ := event["breadcrumbs"].([]any)
	crumbs := make([]any, 0, len(values.breadcrumbs)+len(own))
	for _, crumb := range values.breadcrumbs {
		crumbs = append(crumbs, cloneMap(crumb))
	}
	crumbs = append(crumbs, own...)
	crumbs = crumbs[max(0, len(crumbs)-c.options.MaxBreadcrumbs):]
	if len(crumbs) == 0 {
		delete(event, "breadcrumbs")
		return
	}
	event["breadcrumbs"] = crumbs
}

// addUser adds the user of the app, else the user that HandlerOptions.User finds, and the address
// of the client.
func (c *client) addUser(event Event, values *snapshot, calls *appCalls) {
	user, isGiven := event["user"].(map[string]any)
	if !isGiven && values.user != nil {
		user, isGiven = cloneMap(values.user), true
	}
	request := values.request
	if !isGiven && !values.userRemoved && request != nil && request.user != nil {
		var found User
		safely(func() { found = request.user() })
		user = c.foundUser(found).wire(calls)
	}
	if request != nil && request.ip != "" && !c.options.DisableUserIP && user["ip_address"] == nil {
		if user == nil {
			user = map[string]any{}
		}
		user["ip_address"] = request.ip
	}
	if len(user) > 0 {
		event["user"] = user
	}
}

// foundUser keeps the fields that the options allow, because the SDK found this user itself.
func (c *client) foundUser(user User) User {
	if !c.options.SendUserEmail {
		user.Email = ""
		if strings.Contains(user.ID, "@") {
			user.ID = ""
		}
	}
	if !c.options.SendUserName {
		user.Username, user.Name = "", ""
	}
	return user
}

const maxSafeText = 64

// safeFields are the fields of an error that go out by default, in lowercase with no "_".
var safeFields = map[string]bool{
	"code": true, "errno": true, "number": true, "op": true, "syscall": true, "status": true,
	"statuscode": true, "sqlstate": true, "pgcode": true,
}

// privateFields hold a request, an answer or a configuration. They never go out.
var privateFields = map[string]bool{
	"config": true, "request": true, "req": true, "response": true, "resp": true, "header": true,
	"headers": true, "body": true, "content": true, "args": true, "query": true, "sql": true,
}

// addErrorFields puts the exported fields of the errors into the context "exception". The error
// that is first in the chain wins.
func (c *client) addErrorFields(event Event, d *draft, calls *appCalls) {
	contexts, _ := event["contexts"].(map[string]any)
	if contexts == nil || contexts["exception"] != nil {
		return
	}
	found := map[string]any{}
	for _, item := range d.links {
		value := reflect.ValueOf(item.err)
		for value.Kind() == reflect.Pointer && !value.IsNil() {
			value = value.Elem()
		}
		if value.Kind() != reflect.Struct || namelessTypes[value.Type().PkgPath()+"."+value.Type().Name()] {
			continue
		}
		c.readFields(value, found, calls)
	}
	if len(found) > 0 {
		contexts["exception"] = found
	}
}

var errorType = reflect.TypeFor[error]()

func (c *client) readFields(value reflect.Value, found map[string]any, calls *appCalls) {
	kind := value.Type()
	for index := range kind.NumField() {
		field := kind.Field(index)
		if !field.IsExported() || field.Tag.Get("json") == "-" || found[field.Name] != nil {
			continue
		}
		name := strings.ToLower(strings.ReplaceAll(field.Name, "_", ""))
		if safeFields[name] {
			if plain, ok := safeValue(value.Field(index)); ok {
				found[field.Name] = plain
				continue
			}
		}
		// A linked error is already in the exception list.
		if !c.options.SendErrorFields || privateFields[name] || isPrivate(field.Type) || field.Type.Implements(errorType) {
			continue
		}
		found[field.Name] = serialize(value.Field(index).Interface(), 3, calls)
	}
}

// safeValue gives a short plain value. It calls no method of the app.
func safeValue(value reflect.Value) (any, bool) {
	switch value.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if value.CanUint() {
			return int64(value.Uint()), value.Uint() <= 1<<62
		}
		if value.CanInt() {
			return value.Int(), true
		}
		return value.Bool(), true
	case reflect.String:
		return value.String(), value.Len() > 0 && value.Len() <= maxSafeText
	case reflect.Array:
		// The MySQL driver keeps the SQL state in a [5]byte.
		if value.Type().Elem().Kind() != reflect.Uint8 || value.Len() == 0 || value.Len() > maxSafeText {
			return nil, false
		}
		data := make([]byte, value.Len())
		reflect.Copy(reflect.ValueOf(data), value)
		text := strings.TrimRight(string(data), "\x00")
		return text, text != ""
	default:
		return nil, false
	}
}

// fit makes sure that the JSON of the event is 1 MiB or less. It removes the least useful data
// first.
func (c *client) fit(event Event) []byte {
	if event["message"] == nil && event["exceptions"] == nil {
		c.log.problem("An event had no message and no exceptions. The SDK dropped the event.")
		return nil
	}
	steps := []func(Event){
		func(Event) {}, dropFound, dropBody, dropBreadcrumbs,
		func(event Event) { delete(event, "extra") }, dropSource,
	}
	for _, step := range steps {
		step(event)
		data, err := encode(event)
		if err != nil {
			c.log.problem("The SDK cannot write an event as JSON. The SDK dropped the event.")
			return nil
		}
		if len(data) <= maxEventBytes {
			return data
		}
	}
	c.log.problem("The SDK dropped an event that was larger than 1 MiB after it removed optional data.")
	return nil
}

func dropFound(event Event) {
	if contexts, ok := event["contexts"].(map[string]any); ok {
		delete(contexts, "exception")
	}
}

func dropBody(event Event) {
	if request, ok := event["request"].(map[string]any); ok && request["body"] != nil {
		delete(request, "body")
		request["body_omitted"] = "too_large"
	}
}

func dropBreadcrumbs(event Event) {
	if crumbs, ok := event["breadcrumbs"].([]any); ok {
		event["breadcrumbs"] = crumbs[max(0, len(crumbs)-lastSteps):]
	}
}

func dropSource(event Event) {
	owners, _ := event["exceptions"].([]any)
	for _, owner := range append(owners[:len(owners):len(owners)], event["stacktrace"]) {
		exception, _ := owner.(map[string]any)
		frames, _ := exception["frames"].([]any)
		for _, item := range frames {
			if found, ok := item.(map[string]any); ok {
				delete(found, "context")
				delete(found, "vars")
			}
		}
	}
}
