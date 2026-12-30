package mothtrap

import (
	"context"
	"maps"
	"reflect"
	"sync/atomic"
	"time"
)

// current is the client that Init made. It is nil before Init and after Close.
var current atomic.Pointer[client]

// Init starts the SDK. Call it one time at the start of main.
//
// With no options, it reads MOTHTRAP_URL, MOTHTRAP_KEY, MOTHTRAP_ENVIRONMENT, MOTHTRAP_RELEASE,
// MOTHTRAP_ENABLED and MOTHTRAP_DEBUG. A wrong configuration returns an error and turns the SDK
// off. The app can continue, because each function of the SDK then does nothing. The error never
// has the key.
//
// A second call replaces the first client, which sends its last events in the background.
func Init(options Options) error {
	resolved, key, err := resolve(options)
	var next *client
	if err == nil {
		next = newClient(resolved, key, readBuild())
		// The caller is code of the app, for example main. Its file tells where the module is.
		next.stacks.learn(readFrames(callers()))
	}
	if old := current.Swap(next); old.isOn() {
		go old.close(old.options.ShutdownTimeout)
	}
	return err
}

// active gives the client when it can send events.
func active() *client {
	if found := current.Load(); found.isOn() {
		return found
	}
	return nil
}

// Flush sends the waiting events now. It returns true when no event waits, and false when the time
// is over. An event that the SDK dropped, for example in an outage pause, does not wait.
func Flush(timeout time.Duration) bool {
	c := active()
	if c == nil {
		return true
	}
	// The SDK runs this code itself, for example in a logger. It cannot wait for itself.
	if calledFromAppCode() {
		return false
	}
	return c.worker.flush(timeout)
}

// Close sends the waiting events for ShutdownTimeout at most, and stops the SDK. It returns false
// when some events did not go out. A function such as os.Exit does not run a deferred Close.
func Close() bool {
	c := current.Swap(nil)
	if !c.isOn() {
		return true
	}
	return c.close(c.options.ShutdownTimeout)
}

// CaptureError sends an error with its linked errors, and returns the id of the event. It returns
// an empty text when no event goes out, for example for a nil error.
//
// The event has the stack of this call, unless the error has a StackTrace method.
func CaptureError(ctx context.Context, err error) string {
	c := active()
	if c == nil || err == nil {
		return ""
	}
	return c.captureError(ctx, err, &draft{level: LevelError, how: mechanism{mechanismGeneric, true}})
}

func (c *client) captureError(ctx context.Context, err error, d *draft) (id string) {
	defer c.guard("CaptureError")
	calls := &appCalls{}
	if calls.nested() {
		return ""
	}
	d.links = errorTree(err, calls)
	return c.capture(ctx, calls, d)
}

// CaptureMessage sends a message, and returns the id of the event.
//
// The server groups the messages by their text. For a text with changing values, use
// [CaptureMessageWith].
func CaptureMessage(ctx context.Context, message string, level Level) string {
	return CaptureMessageWith(ctx, message, level, nil)
}

// CaptureMessageWith sends a message with parameters. A placeholder such as {order} in the
// template gets its value from params. The server groups the messages by the template.
func CaptureMessageWith(ctx context.Context, template string, level Level, params map[string]any) (id string) {
	c := active()
	if c == nil {
		return ""
	}
	defer c.guard("CaptureMessage")
	calls := &appCalls{}
	if calls.nested() {
		return ""
	}
	message := c.message(template, params, calls)
	text, _ := message["formatted"].(string)
	return c.capture(ctx, calls, &draft{
		level: normalizeLevel(level, LevelInfo), texts: []string{text, template},
		fields: map[string]any{"message": message}, needsStack: c.options.AttachStacktrace,
	})
}

// message fills the template. A parameter with a sensitive name goes into the text as
// "[Filtered]", because the scrubber cannot find its name in the text.
func (c *client) message(template string, params map[string]any, calls *appCalls) map[string]any {
	template = cutForScrub(template, maxMessage)
	plain, _ := serialize(params, 3, calls).(map[string]any)
	if plain != nil && !c.options.DisableScrub {
		for name, value := range plain {
			probe := map[string]any{"extra": map[string]any{name: clone(value)}}
			c.scrubber.Event(probe)
			if extra, ok := probe["extra"].(map[string]any); ok && extra[name] == filtered {
				plain[name] = filtered
			}
		}
	}
	text, used := fillTemplate(template, plain)
	message := map[string]any{"formatted": text}
	if len(used) > 0 {
		message["template"], message["params"] = template, used
	}
	return message
}

// CaptureEvent sends an event in the form of the protocol. The SDK adds the fields that every
// event has. The data of the event wins over the data of the scope.
func CaptureEvent(ctx context.Context, event Event) (id string) {
	c := active()
	if c == nil || event == nil {
		return ""
	}
	defer c.guard("CaptureEvent")
	calls := &appCalls{}
	if calls.nested() {
		return ""
	}
	fields := structure(event, calls)
	level, _ := fields["level"].(string)
	found := normalizeLevel(Level(level), LevelError)
	fields["level"] = string(found)
	return c.capture(ctx, calls, &draft{level: found, texts: eventTexts(fields), fields: fields})
}

// eventTexts gives the texts of an event for the option IgnoreMessages.
func eventTexts(event Event) []string {
	var out []string
	add := func(value any) {
		if text, ok := value.(string); ok {
			out = append(out, text)
		}
	}
	add(event["message"])
	if message, ok := event["message"].(map[string]any); ok {
		add(message["formatted"])
		add(message["template"])
	}
	if exceptions, ok := event["exceptions"].([]any); ok && len(exceptions) > 0 {
		if first, isObject := exceptions[0].(map[string]any); isObject {
			add(first["message"])
		}
	}
	return out
}

// LastEventID gives the id of the last event of the scope, for example for an error page. It is
// empty when the scope has no event.
func LastEventID(ctx context.Context) string {
	return scopeOf(ctx).memory.getLastID()
}

// AddBreadcrumb adds a step to the next events of the scope.
func AddBreadcrumb(ctx context.Context, breadcrumb Breadcrumb) {
	if c := active(); c != nil {
		c.addBreadcrumb(ctx, &breadcrumb, &Hint{Context: ctx})
	}
}

func (c *client) addBreadcrumb(ctx context.Context, breadcrumb *Breadcrumb, hint *Hint) {
	defer c.guard("AddBreadcrumb")
	if c.options.MaxBreadcrumbs == 0 || isOwnLine(breadcrumb.Message) {
		return
	}
	if hook := c.options.BeforeBreadcrumb; hook != nil {
		if calledFromAppCode() {
			return
		}
		// The hook gets its own map, because the app can use its map again.
		breadcrumb.Data = maps.Clone(breadcrumb.Data)
		var changed *Breadcrumb
		if !safely(func() { changed = hook(breadcrumb, hint) }) {
			c.log.problem("BeforeBreadcrumb had a panic. The SDK dropped the breadcrumb.")
			return
		}
		if changed == nil {
			return
		}
		breadcrumb = changed
	}
	scopeOf(ctx).addBreadcrumb(breadcrumb.wire(&appCalls{}), c.options.MaxBreadcrumbs)
}

// changeScope changes the scope of the context when the SDK is on.
func changeScope(ctx context.Context, change func(*scope)) {
	if c := active(); c != nil {
		defer c.guard("A change of the scope")
		scopeOf(ctx).change(change)
	}
}

// SetUser sets the user of the next events. An empty [User] removes the user.
func SetUser(ctx context.Context, user User) {
	var plain map[string]any
	if active() != nil && !user.isZero() {
		plain = user.wire(&appCalls{})
	}
	changeScope(ctx, func(s *scope) { s.user, s.userRemoved = plain, plain == nil })
}

// SetTag sets a tag of the next events. The server can filter by tag. A name has 64 characters at
// most, and a value 200.
func SetTag(ctx context.Context, name, value string) {
	changeScope(ctx, func(s *scope) { s.tags[name] = cutForScrub(value, maxTag) })
}

// SetTags sets more than one tag.
func SetTags(ctx context.Context, tags map[string]string) {
	for name, value := range tags {
		SetTag(ctx, name, value)
	}
}

// SetContext sets a named group of values of the next events, for example "order". A nil map
// removes it.
func SetContext(ctx context.Context, name string, values map[string]any) {
	if active() == nil {
		return
	}
	if values == nil {
		changeScope(ctx, func(s *scope) { delete(s.contexts, name) })
		return
	}
	plain := serializeMap(values, maxDepth-1, &appCalls{})
	changeScope(ctx, func(s *scope) { s.contexts[name] = plain })
}

// SetExtra sets one more value of the next events.
func SetExtra(ctx context.Context, name string, value any) {
	if active() == nil {
		return
	}
	plain := serialize(value, maxDepth-1, &appCalls{})
	changeScope(ctx, func(s *scope) { s.extra[cut(name, maxName)] = plain })
}

// SetFingerprint sets the parts that group the next events. The part "{{ default }}" is the
// default group of the server. A call with no part removes the fingerprint.
func SetFingerprint(ctx context.Context, parts ...string) {
	own := append([]string(nil), parts...)
	changeScope(ctx, func(s *scope) { s.fingerprint = own })
}

// SetTransaction sets the name of the work of the next events, for example "POST /orders/{id}". An
// empty name removes it.
func SetTransaction(ctx context.Context, name string) {
	changeScope(ctx, func(s *scope) { s.transaction = cutForScrub(name, maxTransaction) })
}

// SetLevel sets the level of the next events. An empty level removes it.
func SetLevel(ctx context.Context, level Level) {
	changeScope(ctx, func(s *scope) { s.level = normalizeLevel(level, "") })
}

// NewScope gives a context with a copy of the scope. A change through the new context does not
// reach the old one. A nil ctx means [context.Background].
func NewScope(ctx context.Context) context.Context {
	if found := findScope(ctx); found != nil {
		return withScope(ctx, found.clone())
	}
	// The global scope applies to all the events, so a copy of it is not necessary.
	return withScope(ctx, newScope())
}

// NewIsolationScope gives a context with a clean scope, for example for one job of a queue. The
// data of the global scope still applies.
func NewIsolationScope(ctx context.Context) context.Context {
	return withScope(ctx, newScope())
}

// AddIntegration names an adapter in the events. Only a package that connects the SDK to a
// framework needs it.
func AddIntegration(name string) {
	if c := active(); c != nil && name != "" {
		c.addIntegration(name)
	}
}

// isNil reports if an interface has a nil pointer.
func isNil(value any) bool {
	if value == nil {
		return true
	}
	found := reflect.ValueOf(value)
	return found.Kind() == reflect.Pointer && found.IsNil()
}
