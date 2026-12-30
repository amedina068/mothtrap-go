package mothtrap

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// ContextKey is the key of a context of a framework that keeps its values by a text. If
// ctx.Value(ContextKey) gives a [context.Context], the SDK looks for the scope in it. The adapter
// for Gin uses it, so that a *gin.Context works as the ctx argument.
const ContextKey = "mothtrap.context"

type scopeKey struct{}

// scope has the data that the app attaches to the next events. All its values are plain values
// that no other code changes, so a capture can read them with no copy of the app data.
type scope struct {
	mutex sync.Mutex

	user        map[string]any
	userRemoved bool
	tags        map[string]string
	contexts    map[string]map[string]any
	extra       map[string]any
	fingerprint []string
	level       Level
	transaction string
	breadcrumbs []map[string]any
	request     *requestInfo
	// memory is the same for all the copies of a scope.
	memory *memory
}

func newScope() *scope {
	return &scope{
		tags: map[string]string{}, contexts: map[string]map[string]any{}, extra: map[string]any{},
		memory: &memory{},
	}
}

// globalScope applies to all the events of the process.
var globalScope = newScope()

// scopeOf gives the scope of a context, else the global scope.
func scopeOf(ctx context.Context) *scope {
	if found := findScope(ctx); found != nil {
		return found
	}
	return globalScope
}

func findScope(ctx context.Context) (found *scope) {
	if ctx == nil {
		return nil
	}
	// The context can be a type of the app, for example a nil pointer.
	defer func() {
		if recover() != nil {
			found = nil
		}
	}()
	if own, ok := ctx.Value(scopeKey{}).(*scope); ok {
		return own
	}
	if inner, ok := ctx.Value(ContextKey).(context.Context); ok && inner != nil {
		own, _ := inner.Value(scopeKey{}).(*scope)
		return own
	}
	return nil
}

func withScope(ctx context.Context, own *scope) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scopeKey{}, own)
}

func (s *scope) clone() *scope {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return &scope{
		user: s.user, userRemoved: s.userRemoved, tags: maps.Clone(s.tags), contexts: maps.Clone(s.contexts),
		extra: maps.Clone(s.extra), fingerprint: s.fingerprint, level: s.level, transaction: s.transaction,
		breadcrumbs: slices.Clone(s.breadcrumbs), request: s.request, memory: s.memory,
	}
}

func (s *scope) change(change func(*scope)) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	change(s)
}

func (s *scope) addBreadcrumb(crumb map[string]any, limit int) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(s.breadcrumbs) >= limit {
		// A new list, because the old one has no more room at its end.
		s.breadcrumbs = append(make([]map[string]any, 0, limit*2), s.breadcrumbs[len(s.breadcrumbs)-limit+1:]...)
	}
	s.breadcrumbs = append(s.breadcrumbs, crumb)
}

// snapshot is a copy of the values of a scope at the time of a capture.
type snapshot struct {
	user        map[string]any
	userRemoved bool
	tags        map[string]string
	contexts    map[string]map[string]any
	extra       map[string]any
	fingerprint []string
	level       Level
	transaction string
	breadcrumbs []map[string]any
	request     *requestInfo
}

// read merges the global scope and the scope of the context. The scope of the context wins.
func (s *scope) read() snapshot {
	out := globalScope.copyValues()
	if s == globalScope {
		return out
	}
	own := s.copyValues()
	maps.Copy(out.tags, own.tags)
	maps.Copy(out.contexts, own.contexts)
	maps.Copy(out.extra, own.extra)
	if own.user != nil || own.userRemoved {
		out.user, out.userRemoved = own.user, own.userRemoved
	}
	if len(own.fingerprint) > 0 {
		out.fingerprint = own.fingerprint
	}
	if own.level != "" {
		out.level = own.level
	}
	if own.transaction != "" {
		out.transaction = own.transaction
	}
	if own.request != nil {
		out.request = own.request
	}
	out.breadcrumbs = append(out.breadcrumbs, own.breadcrumbs...)
	return out
}

func (s *scope) copyValues() snapshot {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return snapshot{
		user: s.user, userRemoved: s.userRemoved, tags: maps.Clone(s.tags), contexts: maps.Clone(s.contexts),
		extra: maps.Clone(s.extra), fingerprint: s.fingerprint, level: s.level, transaction: s.transaction,
		breadcrumbs: slices.Clone(s.breadcrumbs), request: s.request,
	}
}

const (
	maxRemembered = 8
	repeatTime    = time.Second
)

// memory has the last errors that a scope captured, and the id of the last event.
//
// An app often captures an error and also logs it. The SDK sends it one time. The pointer of an
// error is not enough to find a repeat: io.EOF is the same pointer each time. So a repeat is also
// less than one second after the first capture, and it comes from another place in the code.
type memory struct {
	mutex   sync.Mutex
	entries []*remembered
	lastID  string
}

type remembered struct {
	id identity
	// The error stays in the memory of the app, so that no new error gets its address.
	err    error
	moment time.Time
	place  string
}

// remember adds the error of a capture. It returns nil when the capture is a repeat. The caller
// gives the entry to forget when no event comes out.
func (m *memory) remember(links []link, place string) (entry *remembered, isRepeat bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	now := time.Now()
	m.entries = slices.DeleteFunc(m.entries, func(old *remembered) bool { return now.Sub(old.moment) >= repeatTime })
	for _, old := range m.entries {
		if old.place == place {
			continue
		}
		for _, item := range links {
			if id, ok := identify(item.err); ok && id == old.id {
				return nil, true
			}
		}
	}
	id, ok := identify(links[0].err)
	if !ok {
		return nil, false
	}
	if len(m.entries) >= maxRemembered {
		m.entries = slices.Delete(m.entries, 0, 1)
	}
	entry = &remembered{id: id, err: links[0].err, moment: now, place: place}
	m.entries = append(m.entries, entry)
	return entry, false
}

func (m *memory) forget(entry *remembered) {
	if entry == nil {
		return
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.entries = slices.DeleteFunc(m.entries, func(old *remembered) bool { return old == entry })
}

func (m *memory) setLastID(id string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.lastID = id
}

func (m *memory) getLastID() string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.lastID
}
