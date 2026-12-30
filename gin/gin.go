// Package mothtrapgin connects [Mothtrap] to the web framework Gin.
//
//	router := gin.Default()
//	router.Use(mothtrapgin.Middleware())
//
// Add the middleware after gin.Recovery, as in this example. It sends the panic of a handler and
// starts the same panic again. Then gin.Recovery answers the request.
//
// Each request has its own scope. Use the *gin.Context, or the context of c.Request, as the ctx
// argument of the functions of the package mothtrap.
//
// [Mothtrap]: https://pkg.go.dev/github.com/amedina068/mothtrap-go
package mothtrapgin

import (
	"net/http"
	"sync"

	"github.com/amedina068/mothtrap-go"
	"github.com/gin-gonic/gin"
)

// Options are the options of [NewMiddleware]. The SDK catches the panics of the functions.
type Options struct {
	// User finds the user of a request, for example with c.Get. The SDK calls it when an event
	// goes out. By default, the event gets only the ID of this user. The options SendUserEmail
	// and SendUserName of the SDK add more fields. mothtrap.SetUser has no such limit.
	User func(c *gin.Context) mothtrap.User
	// Transaction gives the name of a request. The default is the method and the route, for
	// example "POST /orders/:id".
	Transaction func(c *gin.Context) string
	// ClientIP gives the address of the client behind a proxy. The default is the address of the
	// connection. If you call SetTrustedProxies of Gin, use (*gin.Context).ClientIP here.
	ClientIP func(c *gin.Context) string
}

// Middleware gives each request its own scope, adds the data of the request and of the route to
// its events, and sends the panics of the handlers and the errors that they add with c.Error.
//
// It does not send the errors of the type gin.ErrorTypeBind, because a wrong request is not a
// fault of the app. An error of c.Error has no stack, because the handler already returned. To
// get the stack also, call mothtrap.CaptureError in the handler. The SDK sends the error one time.
func Middleware() gin.HandlerFunc {
	return NewMiddleware(Options{})
}

// NewMiddleware is [Middleware] with options.
func NewMiddleware(options Options) gin.HandlerFunc {
	return func(c *gin.Context) {
		mothtrap.AddIntegration("gin")
		current := &request{context: c}
		defer current.end()
		handler := mothtrap.NewHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			c.Request = r
			// With this value, a *gin.Context works as the ctx argument.
			c.Set(mothtrap.ContextKey, r.Context())
			mothtrap.SetContext(r.Context(), "framework", map[string]any{
				"name": "gin", "version": gin.Version, "route_uri": c.FullPath(), "action": c.HandlerName(),
			})
			defer captureErrors(c)
			c.Next()
		}), handlerOptions(options, current))
		handler.ServeHTTP(c.Writer, c.Request)
	}
}

func handlerOptions(options Options, current *request) mothtrap.HandlerOptions {
	method, path := current.context.Request.Method, current.context.FullPath()
	result := mothtrap.HandlerOptions{Transaction: func(*http.Request) string {
		if name := read(current, options.Transaction); name != "" || path == "" {
			return name
		}
		return method + " " + path
	}}
	if options.User != nil {
		result.User = func(*http.Request) mothtrap.User { return read(current, options.User) }
	}
	if options.ClientIP != nil {
		result.ClientIP = func(*http.Request) string { return read(current, options.ClientIP) }
	}
	return result
}

func captureErrors(c *gin.Context) {
	for _, err := range c.Errors {
		if !err.IsType(gin.ErrorTypeBind) {
			mothtrap.CaptureError(c.Request.Context(), err.Err)
		}
	}
}

// request guards a *gin.Context. Gin uses the same value again for another request, so the SDK
// must not read it after the request ends.
type request struct {
	mutex   sync.Mutex
	context *gin.Context
}

func (r *request) end() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.context = nil
}

func read[T any](r *request, get func(*gin.Context) T) (value T) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.context == nil || get == nil {
		return value
	}
	return get(r.context)
}
