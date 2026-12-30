package mothtrap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	random "math/rand/v2"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amedina068/mothtrap-go/internal/scrub"
)

const maxEventBytes = 1 << 20

// client captures events and gives them to the worker.
type client struct {
	// options has no key.
	options  Options
	log      *sdkLog
	rules    rules
	stacks   *stackBuilder
	scrubber *scrub.Scrubber
	state    *sendState
	worker   *worker
	http     *sender
	release  string

	// isEnding is true after a panic that ends the program used all the time to send the events.
	isEnding atomic.Bool

	mutex        sync.Mutex
	integrations []string
}

func newClient(options Options, key string, build *buildInfo) *client {
	c := &client{
		options: options, log: newLog(options.Logger, options.Debug), rules: newRules(&options),
		stacks:   newStackBuilder(&options, build),
		scrubber: scrub.New(scrub.Options{Fields: options.ScrubFields, Allow: options.ScrubAllow}),
		release:  findRelease(options.Release, build, gitRoot(options.ProjectRoot)),
	}
	if options.Disabled {
		return c
	}
	c.state = newSendState()
	c.worker = newWorker(&options, c.log, c.state)
	if own := options.Transport; own != nil {
		c.worker.send = func(ctx context.Context, items []Item) (int, error) {
			return len(items), own.Send(ctx, items)
		}
		return c
	}
	c.http = newSender(&options, key, c.log, c.state, c.sdk)
	c.worker.target = " to " + c.http.host
	c.worker.send = func(ctx context.Context, items []Item) (int, error) {
		return c.http.send(ctx, items), nil
	}
	return c
}

func (c *client) isOn() bool {
	return c != nil && c.worker != nil
}

func (c *client) close(timeout time.Duration) bool {
	if !c.isOn() {
		return true
	}
	if c.isEnding.Load() {
		timeout = 0
	}
	isFlushed := c.worker.close(timeout)
	if c.http != nil {
		c.http.client.CloseIdleConnections()
	}
	return isFlushed
}

// sdk is the object "sdk" of a batch.
func (c *client) sdk() map[string]any {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	out := map[string]any{
		"name": sdkName, "version": Version,
		// The protocol wants the registry in front of the name.
		"packages": []any{map[string]any{"name": "go:" + modulePath, "version": Version}},
	}
	if len(c.integrations) > 0 {
		out["integrations"] = slices.Clone(c.integrations)
	}
	return out
}

func (c *client) addIntegration(name string) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !slices.Contains(c.integrations, name) {
		c.integrations = append(c.integrations, name)
	}
}

// draft is a capture call before the SDK builds its event.
type draft struct {
	level Level
	how   mechanism
	// links has the error and its linked errors. It is empty for a message.
	links []link
	// panicValue is the value of a panic.
	panicValue any
	isPanic    bool
	// record is the log record of the capture.
	record *slog.Record
	// texts are the texts for the option IgnoreMessages.
	texts []string
	// fields are the fields of the event that only this kind of capture has.
	fields map[string]any
	// needsStack is true for a message with a stack.
	needsStack bool
}

// guard catches a fault of the SDK, so that it never stops the app.
func (c *client) guard(name string) {
	if value := recover(); value != nil {
		c.log.once(name + " had a panic of the type " + opaque(reflect.TypeOf(value)) + ". The SDK dropped the data.")
	}
}

// capture runs the cheap checks, builds the event and gives it to the worker. When the SDK drops
// the event in any case, the app does not pay for the frames and the scrubber.
func (c *client) capture(ctx context.Context, calls *appCalls, d *draft) (id string) {
	defer c.guard("A capture")
	own := scopeOf(ctx)
	values := own.read()
	if cause := c.ignores(&values, calls, d); cause != "" {
		c.log.lost(cause, 1)
		return ""
	}
	if cause := c.state.stop(); cause != "" {
		c.worker.countUnsent()
		c.log.lost(cause, 1)
		return ""
	}
	if c.worker.isFull() {
		c.worker.refuse()
		return ""
	}
	stack, isRepeat := c.readStack(d)
	if isRepeat {
		c.log.lost("that the SDK already handled this panic", 1)
		return ""
	}
	var entry *remembered
	if len(d.links) > 0 {
		if entry, isRepeat = own.memory.remember(d.links, codePlace(stack, d.record)); isRepeat {
			c.log.lost("that the scope already captured this error", 1)
			return ""
		}
	}
	if c.options.SampleRate < 1 && random.Float64() >= c.options.SampleRate { //nolint:gosec // Not a secret.
		c.log.lost("the option SampleRate", 1)
		return ""
	}
	event := c.build(d, stack, calls)
	hint := &Hint{PanicValue: d.panicValue, LogRecord: d.record, Context: ctx}
	if len(d.links) > 0 {
		hint.Error = d.links[0].err
	}
	data := c.prepare(event, &values, d, hint, calls)
	if data == nil {
		own.memory.forget(entry)
		return ""
	}
	id = newID()
	if !c.worker.submit(Item{Type: itemEvent, ID: id, Data: data}) {
		own.memory.forget(entry)
		return ""
	}
	own.memory.setLastID(id)
	return id
}

// ignores gives the rule of the app that ignores the event, or an empty text.
func (c *client) ignores(values *snapshot, calls *appCalls, d *draft) string {
	level := d.level
	if values.level != "" {
		level = values.level
	}
	if c.rules.isTooLow(level) {
		return "the option MinLevel"
	}
	if len(d.links) > 0 {
		if isAnyOf(d.links[0].err, c.rules.errors, calls) {
			return "the option IgnoreErrors"
		}
		if len(c.rules.types) > 0 && matchesType(d.links, c.rules.types) {
			return "the option IgnoreErrorTypes"
		}
	}
	if len(c.rules.transactions) > 0 {
		name, _ := d.fields["transaction"].(string)
		if name == "" {
			name = values.findTransaction()
		}
		if name != "" && c.rules.ignoresTransaction(name) {
			return "the option IgnoreTransactions"
		}
	}
	if len(c.rules.messages)+len(c.rules.patterns) > 0 {
		texts := d.texts
		if len(d.links) > 0 {
			texts = append(slices.Clone(texts), errorMessage(d.links[0].err, calls))
		}
		if d.isPanic && len(d.links) == 0 {
			texts = append(slices.Clone(texts), valueText(d.panicValue, calls))
		}
		if c.rules.ignoresMessage(texts) {
			return "the option IgnoreMessages"
		}
	}
	return ""
}

func (v *snapshot) findTransaction() string {
	if v.transaction != "" || v.request == nil || v.request.transaction == nil {
		return v.transaction
	}
	name := ""
	safely(func() { name = v.request.transaction() })
	return name
}

// readStack reads the stack of the capture call. A log record has the place of the log call.
func (c *client) readStack(d *draft) (stack []frame, isRepeat bool) {
	if len(d.links) == 0 && !d.isPanic && !d.needsStack {
		return nil, false
	}
	frames := readFrames(callers())
	if d.isPanic {
		return panicFrames(frames)
	}
	if d.record == nil {
		if isFromAdapter(frames) {
			return nil, false
		}
		return appFrames(frames), false
	}
	if d.record.PC == 0 {
		return nil, false
	}
	place := readFrames([]uintptr{d.record.PC})
	if len(place) == 0 || (d.needsStack && !c.options.AttachStacktrace) {
		return place, false
	}
	for index := range frames {
		if frames[index].file == place[0].file && frames[index].line == place[0].line {
			return appFrames(frames[index:]), false
		}
	}
	// Another goroutine writes the record, so only the place of the call is known.
	return place, false
}

// codePlace names the line of the app that captured the error.
func codePlace(stack []frame, record *slog.Record) string {
	if len(stack) == 0 {
		return ""
	}
	return fmt.Sprintf("%s:%d %t", stack[0].file, stack[0].line, record != nil)
}

// build makes the event with the fields of the capture itself.
func (c *client) build(d *draft, stack []frame, calls *appCalls) Event {
	event := Event{
		"timestamp": formatTime(time.Now()), "level": string(d.level), "platform": "go",
		"environment": c.options.Environment,
	}
	if d.record != nil && !d.record.Time.IsZero() {
		event["timestamp"] = formatTime(d.record.Time)
	}
	for name, value := range map[string]string{
		"server_name": c.options.ServerName, "release": c.release, "dist": c.options.Dist,
	} {
		if value != "" {
			event[name] = value
		}
	}
	for name, value := range d.fields {
		event[name] = value
	}
	contexts, _ := event["contexts"].(map[string]any)
	merged := map[string]any{
		"runtime": map[string]any{"name": "go", "version": strings.TrimPrefix(runtime.Version(), "go")},
		"os":      operatingSystem(),
	}
	for name, value := range contexts {
		merged[name] = value
	}
	event["contexts"] = merged
	switch {
	case len(d.links) > 0:
		event["exceptions"] = c.stacks.exceptions(d.links, d.how, stack, calls)
	case d.isPanic:
		event["exceptions"] = c.stacks.panicException(d.panicValue, d.how, stack, calls)
	case d.needsStack && len(stack) > 0:
		event["stacktrace"] = map[string]any{"frames": c.stacks.wire(stack)}
	default:
	}
	return event
}

// newID makes a random UUID, version 4.
func newID() string {
	var data [16]byte
	_, _ = rand.Read(data[:]) // It never returns an error.
	data[6] = data[6]&0x0f | 0x40
	data[8] = data[8]&0x3f | 0x80
	text := hex.EncodeToString(data[:])
	return text[:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:]
}
