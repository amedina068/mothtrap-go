# Integrations

## net/http

`mothtrap.Handler(next)` does these steps for each request:

1. It makes a clean scope and puts it into the context of the request.
2. It copies the method, the URL, the allowed headers and the address of the client.
3. It calls your handler.
4. If your handler has a panic, it sends an event with the level `error`. Then it starts the same panic again. The server of `net/http` closes the connection, or your own middleware answers.

More rules:

- The middleware does not send `http.ErrAbortHandler`, because this panic only stops the answer.
- It gives your handler the `ResponseWriter` of the server with no wrapper, so `http.Flusher`, `http.Hijacker` and `http.ResponseController` work.
- It sends no event for an answer with the status 500. Capture the error in the handler.
- If two `Handler` are around one request, they share one scope, and a panic gives one event.
- If a goroutine uses the context of the request after the end of the request, its events still have the request.

The transaction comes from `Request.Pattern`, which `http.ServeMux` sets. For another router, use `HandlerOptions.Transaction` or `mothtrap.SetTransaction`. If the pattern has no method, the SDK adds the method of the request.

A middleware between `mothtrap.Handler` and the mux that calls `r.WithContext` makes a copy of the request. The mux sets the pattern on the copy, so the SDK cannot read it. Put `mothtrap.Handler` directly around the mux:

```go
handler := identifyUser(mothtrap.Handler(mux))
log.Println(http.ListenAndServe(":8080", handler))
```

In this order, `identifyUser` runs before the scope of the request exists. If it must call `mothtrap.SetUser`, put it inside, and set the transaction in your handlers.

## Gin

The module `github.com/amedina068/mothtrap-go/gin` has the package `mothtrapgin`. It needs Gin 1.12 or later.

- Add the middleware after `gin.Recovery()`. In the other order, `gin.Recovery()` catches the panic first, and the SDK does not see it.
- `*gin.Context` works as the `ctx` argument of each function of the SDK.
- The transaction is the method and the route, for example `POST /orders/:id`. A request with no route has no transaction.
- The context `framework` has the version of Gin, the route and the name of the handler.
- At the end of the request, the SDK sends each error of `c.Errors`, but not an error of the type `gin.ErrorTypeBind`. An error of `c.Error` has no stack, because the handler already returned. If you need the stack, call `mothtrap.CaptureError(c, err)` in the handler. The SDK then sends the error one time.

`NewMiddleware` has the options `User`, `Transaction` and `ClientIP`. They get the `*gin.Context`. If you called `SetTrustedProxies`, you can use the address that Gin finds:

```go
router := gin.New()
router.Use(gin.Recovery(), mothtrapgin.NewMiddleware(mothtrapgin.Options{
	ClientIP: func(c *gin.Context) string { return c.ClientIP() },
}))
```

CAUTION: By default, Gin trusts each proxy. Then a client can write its own address. Call `SetTrustedProxies` first.

The adapter needs Go 1.26 or later, because the dependencies of Gin have security fixes that need it.

## chi and Echo

The [README](../README.md#web-frameworks) has the code. The tests of this repo run it.

- chi sets `Request.Pattern`, so the SDK finds the route.
- Echo does not set it. The middleware `captureErrors` of the README sets the transaction, and sends the errors that a handler returns.

For another framework, use the middleware for `net/http` if the framework accepts one. If it does not, call `mothtrap.NewIsolationScope` and `mothtrap.CapturePanic` in a middleware of your own.

## log/slog

- A record always goes to your handler, also when the SDK is off. The level of your handler applies only to your handler. The SDK also gets the records that your handler does not write.
- `WithAttrs` and `WithGroup` work. An attribute of a group goes into an object with the name of the group.
- The first attribute with an error gives the error of the event. An attribute with the name `error` or `err` wins.
- The levels between two names of `slog` go to the next lower level. A level of `slog.LevelError+4` or more is `critical`, and one of `slog.LevelError+6` or more is `fatal`.
- The event has the place of the log call. For the full stack, set `AttachStacktrace`.
- `slog.SetDefault` also sends the lines of the package `log` to the handler, at the level `INFO`. So they become breadcrumbs.

## Workers and commands

For a worker, see [Goroutines and jobs](../README.md#goroutines-and-jobs). For a command, defer `mothtrap.Close()` in `main`, and call `os.Exit` only after it:

```go
package main

import (
	"context"
	"log"
	"os"

	"github.com/amedina068/mothtrap-go"
)

func main() {
	os.Exit(run())
}

func run() int {
	if err := mothtrap.Init(mothtrap.Options{}); err != nil {
		log.Println(err)
	}
	defer mothtrap.Close()
	defer mothtrap.Recover()

	ctx := context.Background()
	if err := checkout(ctx); err != nil {
		mothtrap.CaptureError(ctx, err)
		return 1
	}
	return 0
}
```
