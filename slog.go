package mothtrap

import (
	"context"
	"log/slog"
	"math"
	"slices"
)

// SlogOff turns off the events or the breadcrumbs of [NewSlogHandler].
const SlogOff = slog.Level(math.MaxInt32)

// SlogOptions are the options of [NewSlogHandler].
type SlogOptions struct {
	// EventLevel is the lowest level of a record that becomes an event. The default is
	// slog.LevelError.
	EventLevel slog.Leveler
	// BreadcrumbLevel is the lowest level of a record that becomes a breadcrumb. The default is
	// slog.LevelInfo.
	BreadcrumbLevel slog.Leveler
}

type slogHandler struct {
	next                slog.Handler
	events, breadcrumbs slog.Leveler
	// fields are the attributes of WithAttrs. The groups are the names of WithGroup.
	fields []groupedField
	groups []string
	// failure is the first error in the attributes of WithAttrs.
	failure attributeError
}

// attributeError is the error of an attribute, and the names of its groups and of the attribute.
type attributeError struct {
	err  error
	path []string
}

// groupedField is an attribute with a plain value, and the groups that it is in.
type groupedField struct {
	groups []string
	values map[string]any
}

// NewSlogHandler sends the records of log/slog to Mothtrap and to the next handler. A record of
// the level ERROR becomes an event. A record of the level INFO or higher becomes a breadcrumb.
//
// If an attribute has an error, the event has the error and its linked errors. The other
// attributes go into "extra". Use the functions with a context, for example slog.ErrorContext, so
// that the record uses the scope of the context. The next handler can be nil.
func NewSlogHandler(next slog.Handler, options *SlogOptions) slog.Handler {
	h := &slogHandler{next: next, events: slog.LevelError, breadcrumbs: slog.LevelInfo}
	if isNil(next) {
		h.next = nil
	}
	if options != nil {
		if options.EventLevel != nil {
			h.events = options.EventLevel
		}
		if options.BreadcrumbLevel != nil {
			h.breadcrumbs = options.BreadcrumbLevel
		}
	}
	return h
}

// Enabled implements [slog.Handler].
func (h *slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.isForSDK(level) || (h.next != nil && h.next.Enabled(ctx, level))
}

func (h *slogHandler) isForSDK(level slog.Level) bool {
	return active() != nil && (level >= h.events.Level() || level >= h.breadcrumbs.Level())
}

// Handle implements [slog.Handler].
func (h *slogHandler) Handle(ctx context.Context, record slog.Record) error {
	if h.isForSDK(record.Level) && !isOwnLine(record.Message) {
		h.observe(ctx, &record)
	}
	if h.next == nil || !h.next.Enabled(ctx, record.Level) {
		return nil
	}
	return h.next.Handle(ctx, record)
}

// observe makes the event and the breadcrumb of a record.
func (h *slogHandler) observe(ctx context.Context, record *slog.Record) {
	c := active()
	if c == nil {
		return
	}
	defer c.guard("The slog handler")
	calls := &appCalls{}
	if calls.nested() {
		return
	}
	attributes := make([]slog.Attr, 0, record.NumAttrs())
	record.Attrs(func(attribute slog.Attr) bool {
		attributes = append(attributes, attribute)
		return true
	})
	fields := h.fields
	if len(attributes) > 0 {
		fields = append(slices.Clone(fields), groupedField{h.groups, plainAttributes(attributes, calls)})
	}
	data := joinFields(fields)
	level := levelFromSlog(record.Level)
	// The event comes first, so that it does not have its own breadcrumb.
	if record.Level >= h.events.Level() {
		failure := h.failure
		if found := findError(attributes, h.groups); found.err != nil {
			failure = found
		}
		own := record.Clone()
		extra := cloneMap(data)
		// The event has this error in its exceptions.
		removeField(extra, failure.path)
		h.capture(ctx, c, calls, &own, failure.err, level, extra)
	}
	if record.Level >= h.breadcrumbs.Level() {
		kind := "default"
		if record.Level >= slog.LevelError {
			kind = "error"
		}
		c.addBreadcrumb(ctx, &Breadcrumb{
			Type: kind, Category: "log", Message: record.Message, Level: level, Data: data, Timestamp: record.Time,
		}, &Hint{LogRecord: record, Context: ctx})
	}
}

func (h *slogHandler) capture(
	ctx context.Context, c *client, calls *appCalls, record *slog.Record, err error, level Level, data map[string]any,
) {
	d := &draft{
		level: level, how: mechanism{mechanismSlog, true}, record: record, texts: []string{record.Message},
		fields: map[string]any{"message": map[string]any{"formatted": cutForScrub(record.Message, maxMessage)}},
	}
	if len(data) > 0 {
		d.fields["extra"] = data
	}
	if err != nil {
		d.links = errorTree(err, calls)
	} else {
		d.needsStack = true
	}
	c.capture(ctx, calls, d)
}

// WithAttrs implements [slog.Handler]. It copies the values now, because the app can change them
// before the next record.
func (h *slogHandler) WithAttrs(attributes []slog.Attr) slog.Handler {
	if len(attributes) == 0 {
		return h
	}
	out := *h
	if h.next != nil {
		out.next = h.next.WithAttrs(attributes)
	}
	calls := &appCalls{}
	out.fields = append(slices.Clone(h.fields), groupedField{h.groups, plainAttributes(attributes, calls)})
	if out.failure.err == nil {
		out.failure = findError(attributes, h.groups)
	}
	return &out
}

// WithGroup implements [slog.Handler].
func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	out := *h
	if h.next != nil {
		out.next = h.next.WithGroup(name)
	}
	out.groups = append(slices.Clone(h.groups), name)
	return &out
}

func plainAttributes(attributes []slog.Attr, calls *appCalls) map[string]any {
	s := newSerializer(maxDepth-1, calls)
	out := map[string]any{}
	s.attributes(attributes, 1, out)
	return out
}

// joinFields puts the attributes into one object, with an object for each group.
func joinFields(fields []groupedField) map[string]any {
	out := map[string]any{}
	for _, field := range fields {
		if len(field.values) == 0 {
			continue
		}
		target := out
		for _, name := range field.groups {
			inner, ok := target[name].(map[string]any)
			if !ok {
				inner = map[string]any{}
				target[name] = inner
			}
			target = inner
		}
		for name, value := range field.values {
			target[name] = clone(value)
		}
	}
	return out
}

// removeField removes a field of an object in objects, and each object that is then empty.
func removeField(object map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	if inner, ok := object[path[0]].(map[string]any); ok && len(path) > 1 {
		removeField(inner, path[1:])
		if len(inner) > 0 {
			return
		}
	}
	delete(object, path[0])
}

// findError gives the error of the attribute "error" or "err", else the first error.
func findError(attributes []slog.Attr, groups []string) (first attributeError) {
	for _, attribute := range attributes {
		path := append(slices.Clone(groups), attribute.Key)
		var found attributeError
		switch attribute.Value.Kind() {
		case slog.KindGroup:
			if attribute.Key == "" {
				path = groups
			}
			found = findError(attribute.Value.Group(), path)
		case slog.KindAny, slog.KindLogValuer:
			if err, ok := attribute.Value.Any().(error); ok && err != nil {
				found = attributeError{err, path}
			}
		default:
		}
		if found.err != nil && (attribute.Key == "error" || attribute.Key == "err") {
			return found
		}
		if first.err == nil {
			first = found
		}
	}
	return first
}
