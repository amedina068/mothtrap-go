package mothtrap

import (
	"net/http"
	"strings"
)

// HandlerOptions are the options of [NewHandler]. The SDK calls the functions when an event goes
// out, in the goroutine of the capture. It catches their panics.
type HandlerOptions struct {
	// User finds the user of a request, for example in its context. By default, the event gets
	// only the ID of this user. The options SendUserEmail and SendUserName add more fields.
	// SetUser has no such limit.
	User func(request *http.Request) User
	// Transaction gives the name of a request, for example for a router that does not set
	// Request.Pattern.
	Transaction func(request *http.Request) string
	// ClientIP gives the address of the client behind a proxy. The default is the address of the
	// connection. The SDK does not read X-Forwarded-For, because each client can write it.
	ClientIP func(request *http.Request) string
}

type handler struct {
	next    http.Handler
	options HandlerOptions
}

// Handler gives each request its own scope, adds the data of the request to its events, and sends
// the panics of the next handler. After that, it starts the same panic again, so the server works
// as before. It does not send http.ErrAbortHandler.
//
// Use r.Context() as the ctx argument in the handlers. The transaction is the pattern of
// [http.ServeMux], for example "POST /orders/{id}".
func Handler(next http.Handler) http.Handler {
	return NewHandler(next, HandlerOptions{})
}

// NewHandler is [Handler] with options.
func NewHandler(next http.Handler, options HandlerOptions) http.Handler {
	return &handler{next: next, options: options}
}

// ServeHTTP implements [http.Handler].
func (h *handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	own := findScope(request.Context())
	if own == nil || !own.hasRequest() {
		own = newScope()
		request = request.WithContext(withScope(request.Context(), own))
		info := h.read(request)
		own.change(func(s *scope) { s.request = &info })
	}
	// If another Handler already has this request, the inner one can know more about it.
	own.change(func(s *scope) { s.request = h.connect(*s.request, request) })
	defer func() {
		if value := recover(); value != nil {
			if value != http.ErrAbortHandler { //nolint:errorlint // The server compares the value itself.
				capturePanic(request.Context(), value, LevelError)
			}
			panic(value)
		}
	}()
	h.next.ServeHTTP(writer, request)
}

func (s *scope) hasRequest() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.request != nil
}

// read copies the data of the request. It also copies the body while the handler reads it, when
// the option RequestBody allows it.
func (h *handler) read(request *http.Request) requestInfo {
	var headers []string
	limit := 0
	if c := active(); c != nil {
		headers = c.options.RequestHeaders
		limit = bodyLimit(c.options.RequestBody)
	}
	info := newRequestInfo(request, headers)
	info.ip = clientAddress(request.RemoteAddr)
	if limit > 0 && request.Body != nil && request.Body != http.NoBody {
		info.body = &bodyCopy{ReadCloser: request.Body, limit: limit, length: request.ContentLength}
		request.Body = info.body
	}
	return *info
}

// connect gives a copy of the request data with the functions that read the live request.
func (h *handler) connect(info requestInfo, request *http.Request) *requestInfo {
	info.transaction = func() string {
		if h.options.Transaction != nil {
			if name := h.options.Transaction(request); name != "" {
				return name
			}
		}
		return patternName(request)
	}
	if h.options.User != nil {
		info.user = func() User { return h.options.User(request) }
	}
	if h.options.ClientIP != nil {
		safely(func() { info.ip = clientAddress(h.options.ClientIP(request)) })
	}
	return &info
}

// patternName gives the method and the pattern of the route. A pattern of http.ServeMux can have
// no method.
func patternName(request *http.Request) string {
	pattern := request.Pattern
	if pattern == "" {
		return ""
	}
	if method, _, found := strings.Cut(pattern, " "); found && method == strings.ToUpper(method) {
		return pattern
	}
	return requestMethod(request.Method) + " " + pattern
}
