# mothtrap-go

The Go SDK of [Mothtrap](https://mothtrap.amedina.me), a self-hosted error tracker. It sends the errors, the panics and the log messages of a Go app to your Mothtrap server.

[Reference](https://pkg.go.dev/github.com/amedina068/mothtrap-go) · [Mothtrap server](https://github.com/amedina068/mothtrap) · [Website](https://mothtrap.amedina.me) · [CLI](https://github.com/amedina068/mothtrap-cli) · [Protocol](https://github.com/amedina068/mothtrap-protocol) · Other SDKs: [PHP](https://github.com/amedina068/mothtrap-php), [Laravel](https://github.com/amedina068/mothtrap-laravel), [JavaScript](https://github.com/amedina068/mothtrap-js), [Python](https://github.com/amedina068/mothtrap-python), [Rust](https://github.com/amedina068/mothtrap-rust)

## Install

```sh
go get github.com/amedina068/mothtrap-go
```

The package needs Go 1.25 or later. It has no dependencies. The adapter for Gin is a separate module, and it needs Go 1.26 or later.

## Quick start

1. In Mothtrap, open the **Keys** page of the project and copy the server key (`mts_...`). Mothtrap shows a server key one time. If you do not have the key, click **Rotate** to get a new one. The old key then stops.
2. Set the URL and the key in the environment of the app:

   ```sh
   export MOTHTRAP_URL=https://errors.example.com
   export MOTHTRAP_KEY=mts_...
   ```

3. Start the SDK at the top of `main`:

   ```go
   package main

   import (
   	"log"

   	"github.com/amedina068/mothtrap-go"
   )

   func main() {
   	if err := mothtrap.Init(mothtrap.Options{Environment: "production"}); err != nil {
   		log.Println(err)
   	}
   	defer mothtrap.Close()
   	defer mothtrap.Recover()

   	// Your app.
   }
   ```

`Init` returns an error when the configuration is wrong. Then the SDK is off, and the app can continue. `Close` sends the last events. `Recover` sends a panic of `main`, and the program still ends with the exit code 2.

The SDK does not load a `.env` file. You can also set `URL` and `Key` in the options.

Go has no global hook for errors. So the SDK sends only these events:

- The errors that you give to [`CaptureError`](#send-events).
- The records of [`log/slog`](#logging) at the level `ERROR`, with the handler of the SDK.
- The panics of the [web handlers](#web-frameworks), of `main` and of the [goroutines](#goroutines-and-jobs) that start with `mothtrap.Go`.

CAUTION: The server key is a secret. Keep it out of git and out of the front end.

## Make sure that it works

Put this line after `Init`, then start the app one time with `MOTHTRAP_DEBUG=1`:

```go
mothtrap.CaptureMessage(context.Background(), "Mothtrap works", mothtrap.LevelInfo)
```

The message is in the issues of the project after some seconds. If it is not there, read the lines with `[mothtrap]` and [Troubleshooting](#troubleshooting). A new key works after about 10 seconds.

## Web frameworks

The middleware gives each request its own scope. It adds the data of the request to the events, and it sends the panics. After that, it starts the same panic again, so your server answers as before.

Use the context of the request as the first argument of each function. Then the event has the URL, the route and the user of the request.

### net/http

```go
package main

import (
	"log"
	"net/http"

	"github.com/amedina068/mothtrap-go"
)

func main() {
	if err := mothtrap.Init(mothtrap.Options{}); err != nil {
		log.Println(err)
	}
	defer mothtrap.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := charge(r.Context(), order); err != nil {
			mothtrap.CaptureError(r.Context(), err)
			http.Error(w, "The payment failed.", http.StatusBadGateway)
		}
	})
	log.Println(http.ListenAndServe(":8080", mothtrap.Handler(mux)))
}
```

The transaction is the pattern of the route, for example `POST /orders/{id}`. The SDK can read the pattern only when no middleware between `mothtrap.Handler` and the mux changes the request with `WithContext`. If you have such a middleware, put it outside of `mothtrap.Handler`, or call `mothtrap.SetTransaction`.

### Gin

```sh
go get github.com/amedina068/mothtrap-go/gin
```

```go
package main

import (
	"log"

	"github.com/amedina068/mothtrap-go"
	mothtrapgin "github.com/amedina068/mothtrap-go/gin"
	"github.com/gin-gonic/gin"
)

func main() {
	if err := mothtrap.Init(mothtrap.Options{}); err != nil {
		log.Println(err)
	}
	defer mothtrap.Close()

	router := gin.Default()
	router.Use(mothtrapgin.Middleware())
	router.POST("/orders/:id", func(c *gin.Context) {
		if err := charge(c, order); err != nil {
			_ = c.Error(err)
			c.AbortWithStatus(502)
		}
	})
	log.Println(router.Run())
}
```

Add the middleware after `gin.Recovery()`. `gin.Default()` already has it. The adapter also sends the errors of `c.Error`, but not the errors of the type `gin.ErrorTypeBind`.

### chi

```go
import (
	"net/http"

	"github.com/amedina068/mothtrap-go"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func newRouter() http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.Recoverer, mothtrap.Handler)
	router.Get("/orders/{id}", showOrder)
	return router
}
```

### Echo

```go
import (
	"errors"
	"net/http"

	"github.com/amedina068/mothtrap-go"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func newServer() *echo.Echo {
	server := echo.New()
	server.Use(middleware.Recover(), echo.WrapMiddleware(mothtrap.Handler), captureErrors)
	server.GET("/orders/:id", showOrder)
	return server
}

// captureErrors names the route and sends the errors that a handler returns.
func captureErrors(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		ctx := c.Request().Context()
		mothtrap.SetTransaction(ctx, c.Request().Method+" "+c.Path())
		err := next(c)
		var answer *echo.HTTPError
		if err != nil && (!errors.As(err, &answer) || answer.Code >= http.StatusInternalServerError) {
			mothtrap.CaptureError(ctx, err)
		}
		return err
	}
}
```

`captureErrors` does not send an `echo.HTTPError` with a status below 500.

[Integrations](docs/integrations.md) has the details of each framework.

## Identify the user

Call `SetUser` in each request, after your authentication:

```go
func identifyUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user := currentUser(r); user != nil {
			mothtrap.SetUser(r.Context(), mothtrap.User{
				ID:       user.ID,
				Username: user.Username,
				Data:     map[string]any{"plan": user.Plan},
			})
		}
		next.ServeHTTP(w, r)
	})
}
```

Put this middleware inside of `mothtrap.Handler`. In Gin, `*gin.Context` is also a context, so `mothtrap.SetUser(c, ...)` works.

Your code decides. Each field that you give goes out: `ID`, `Email`, `Username`, `Name`, `IPAddress` and your own fields in `Data`. No option is necessary.

- Passwords, tokens, card numbers and other credentials become `[Filtered]`, also in nested fields.
- An empty `mothtrap.User{}` removes the user. The event keeps the IP address of the request.

CAUTION: Do not put a full row of a database into `Data`. Each exported field goes out. The SDK cannot know that a field with the name `PwDigest` is a secret. Select the fields.

You can also give a function that finds the user. The SDK calls it only when an event goes out:

```go
handler := mothtrap.NewHandler(mux, mothtrap.HandlerOptions{
	User: func(r *http.Request) mothtrap.User {
		if user := currentUser(r); user != nil {
			return mothtrap.User{ID: user.ID}
		}
		return mothtrap.User{}
	},
})
log.Println(http.ListenAndServe(":8080", handler))
```

From this function, only the `ID` goes out. The options `SendUserEmail` and `SendUserName` add the other fields. If the `ID` is an email address, it goes out only with `SendUserEmail`.

### The IP address behind a proxy

If a proxy or a load balancer is in front of your app, the address of the connection is the address of the proxy. The SDK does not read `X-Forwarded-For`, because any client can write it. If your proxy sets a header, give the address yourself:

```go
handler := mothtrap.NewHandler(mux, mothtrap.HandlerOptions{
	ClientIP: func(r *http.Request) string { return r.Header.Get("X-Real-Ip") },
})
log.Println(http.ListenAndServe(":8080", handler))
```

CAUTION: Do this only when the app gets no request that did not go through the proxy.

An `IPAddress` that you give to `SetUser` wins.

## Send events

```go
if err := charge(ctx, order); err != nil {
	mothtrap.CaptureError(ctx, err)
}

// Mothtrap groups the events of one template in one issue.
mothtrap.CaptureMessageWith(ctx, "Order {order} failed", mothtrap.LevelWarning, map[string]any{"order": order.ID})

mothtrap.AddBreadcrumb(ctx, mothtrap.Breadcrumb{
	Message: "Cart loaded", Category: "app", Data: map[string]any{"items": len(order.Items)},
})
mothtrap.SetTag(ctx, "tenant", "acme")
mothtrap.SetContext(ctx, "order", map[string]any{"id": order.ID})

// This change applies only to the events with the context slow.
slow := mothtrap.NewScope(ctx)
mothtrap.SetFingerprint(slow, "payments", "{{ default }}")
mothtrap.CaptureMessage(slow, "The payment provider is slow", mothtrap.LevelWarning)
```

| Function | Effect |
|---|---|
| `Init(options)` | Starts the SDK. A second call replaces the client. |
| `CaptureError(ctx, err)` | Sends an error with its linked errors. Returns the event id. A nil error does nothing. |
| `CaptureMessage(ctx, message, level)` | Sends a message. |
| `CaptureMessageWith(ctx, template, level, params)` | Sends a message with parameters. |
| `CaptureEvent(ctx, event)` | Sends an event in the shape of the protocol. |
| `CapturePanic(ctx, value)` | Sends the value of `recover()`. Call it in the deferred function. |
| `Recover()` | Deferred in `main`: sends the panic, waits for the send and starts the panic again. |
| `Go(ctx, function)` | Starts a goroutine with the scope of `ctx` and the rule of `Recover`. |
| `AddBreadcrumb(ctx, breadcrumb)` | Adds a breadcrumb. |
| `SetUser`, `SetTag`, `SetTags`, `SetContext`, `SetExtra`, `SetFingerprint`, `SetTransaction`, `SetLevel` | Change the scope of `ctx`. |
| `NewScope(ctx)` | Returns a context with a copy of the scope. |
| `NewIsolationScope(ctx)` | Returns a context with a clean scope, for one job. |
| `Handler(next)`, `NewHandler(next, options)` | The middleware for `net/http`. |
| `NewSlogHandler(next, options)` | The handler for `log/slog`. |
| `Flush(timeout)` | Sends the queued events now. Returns `false` when the time is over. |
| `Close()` | Sends the queued events, then stops the SDK. |
| `LastEventID(ctx)` | The id of the last event of the scope. |

The functions do nothing before `Init`, and they never panic into the app. A nil `ctx` means `context.Background()`. The levels are `debug`, `info`, `warning`, `error`, `critical` and `fatal`.

CAUTION: `os.Exit` and `log.Fatal` do not run the deferred functions. Call `mothtrap.Close()` before them.

### Scopes

The user, the tags and the breadcrumbs are in a scope, and the scope is in the `context.Context`. `Handler`, `NewScope` and `NewIsolationScope` make a scope. If a context has no scope, the function changes the global scope, and its data goes into the events of the full program.

### Logging

The handler of the SDK gives each record to your handler. A record at the level `ERROR` also becomes an event. A record at `INFO` or higher becomes a breadcrumb:

```go
logger := slog.New(mothtrap.NewSlogHandler(slog.NewJSONHandler(os.Stderr, nil), nil))
slog.SetDefault(logger)

slog.ErrorContext(ctx, "The payment failed", "error", charge(ctx, order), "order", order.ID)
```

- If an attribute has an error, the event has the error with its linked errors. The other attributes go into `extra`.
- Use the functions with a context, for example `slog.ErrorContext`. Without the context, the event has no request and no user.
- If your code captures an error and also logs it, the SDK sends one event.

`SlogOptions` changes the levels. `SlogOff` turns a part off:

```go
handler := mothtrap.NewSlogHandler(slog.NewTextHandler(os.Stderr, nil), &mothtrap.SlogOptions{
	EventLevel:      slog.LevelWarn,
	BreadcrumbLevel: mothtrap.SlogOff,
})
slog.SetDefault(slog.New(handler))
```

### Goroutines and jobs

CAUTION: A panic in a goroutine that starts with `go` ends the program with no event. Go has no global hook for such a panic. Use `mothtrap.Go`:

```go
mothtrap.Go(ctx, func(ctx context.Context) {
	sendMail(ctx, order)
})
```

The function gets a copy of the scope, so its events have the user and the request. The panic still ends the program.

If the context of a request is the argument, the work stops when the request ends. For work that must continue, use `context.WithoutCancel(ctx)`.

For a job in a worker, use `NewIsolationScope`:

```go
func runJob(ctx context.Context, job Job) {
	ctx = mothtrap.NewIsolationScope(ctx)
	mothtrap.SetContext(ctx, "job", map[string]any{"name": job.Name, "attempts": job.Attempts})
	mothtrap.SetTransaction(ctx, job.Name)
	defer func() {
		// This worker continues after a panic of a job.
		if value := recover(); value != nil {
			mothtrap.CapturePanic(ctx, value)
		}
	}()
	if err := job.Run(ctx); err != nil {
		mothtrap.CaptureError(ctx, err)
	}
}
```

### Signals

Go runs no deferred function when a signal such as `SIGTERM` ends the process. Stop your server on the signal, then `main` returns and `Close` sends the last events:

```go
package main

import (
	"context"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/amedina068/mothtrap-go"
)

func main() {
	if err := mothtrap.Init(mothtrap.Options{}); err != nil {
		log.Println(err)
	}
	defer mothtrap.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server := &http.Server{Addr: ":8080", Handler: mothtrap.Handler(mux)}
	mothtrap.Go(ctx, func(context.Context) {
		if err := server.ListenAndServe(); err != nil {
			log.Println(err)
		}
		stop()
	})
	<-ctx.Done()

	limit, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(limit)
}
```

### Tests of your app

To send nothing in the tests, set `MOTHTRAP_ENABLED=false`, or do not call `Init`. To read the events, use `MemoryTransport`:

```go
func TestCheckoutReportsTheError(t *testing.T) {
	memory := &mothtrap.MemoryTransport{}
	if err := mothtrap.Init(mothtrap.Options{Transport: memory}); err != nil {
		t.Fatal(err)
	}
	defer mothtrap.Close()

	_ = checkout(t.Context())

	mothtrap.Flush(time.Second)
	if count := len(memory.Events()); count != 1 {
		t.Errorf("got %d events, want 1", count)
	}
}
```

## Options

The zero value of each option means its default. In an option with a number, a negative number turns the part off, for example `MaxRetries: -1`.

| Option | Default | Effect |
|---|---|---|
| `URL` | `MOTHTRAP_URL` | The base URL of the Mothtrap server. See [HTTPS and internal hosts](#https-and-internal-hosts). |
| `Key` | `MOTHTRAP_KEY` | The server key of the project. |
| `Disabled` | `false`, or `true` with `MOTHTRAP_ENABLED=false` | Turns off all sends. |
| `Environment` | `MOTHTRAP_ENVIRONMENT`, else `production` | The environment of the events. |
| `Release` | `MOTHTRAP_RELEASE`, else the [commit](#the-release) | The release of the events. |
| `Dist` | none | The build of the release. |
| `ServerName` | the host name | The server name in the events. |
| `Tags` | none | Tags for all events, for example `{"region": "mx"}`. |
| `Debug` | `MOTHTRAP_DEBUG`, else `false` | Logs the cause for each event that does not go out. |
| `Logger` | the standard error | `func(line string)`. Gets the log lines of the SDK. |
| `MinLevel` | none | The lowest level that goes out. |
| `IgnoreErrors` | none | Errors that do not go out, for example `context.Canceled`. The SDK compares with `errors.Is`. |
| `IgnoreErrorTypes` | none | Names of types, for example `"NotFoundError"` or `"example.com/shop/orders.NotFoundError"`. |
| `IgnoreMessages` | none | Parts of the message. |
| `IgnoreMessagePatterns` | none | Regular expressions for the message. |
| `IgnoreTransactions` | none | Transaction names, for example `"GET /health"`. `*` matches each text. |
| `SampleRate` | `1` | The share of the events that go out, more than 0 and at most 1. |
| `BeforeSend` | none | Changes an event, or returns nil to drop it. If it panics, the SDK drops the event. |
| `BeforeBreadcrumb` | none | Changes a breadcrumb, or returns nil to drop it. |
| `MaxBreadcrumbs` | `50` | The breadcrumbs that an event keeps, 100 at most. |
| `SendUserEmail` | `false` | Adds the email of the user that `HandlerOptions.User` finds. |
| `SendUserName` | `false` | Adds the username and the name of the user that `HandlerOptions.User` finds. |
| `DisableUserIP` | `false` | `true` sends no [IP address](#the-ip-address-behind-a-proxy) of the client. |
| `SendErrorFields` | `false` | Sends all the exported fields of an error. |
| `RequestBody` | `RequestBodyNever` | `RequestBodyNever`, `RequestBodySmall` (10 KiB or less) or `RequestBodyAlways` (64 KiB or less). The SDK sends only JSON and forms, and never a file. |
| `RequestHeaders` | none | More request headers to send. |
| `DisableScrub` | `false` | `true` sends the events with no filter for secrets. |
| `ScrubFields` | none | More key names to filter. |
| `ScrubAllow` | none | Exact key names that the scrubber keeps, for example `session_type`. |
| `AttachStacktrace` | `false` | Adds the call stack to a message. |
| `ContextLines` | `5` | The source lines before and after each frame line, 5 at most. |
| `InAppInclude` | none | Prefixes of packages or of paths. Their frames are in your app. |
| `InAppExclude` | none | Prefixes of packages or of paths. Their frames are not in your app. |
| `ProjectRoot` | the folder of the module | Frame paths are relative to this folder. |
| `ShutdownTimeout` | 2 s | The longest wait of `Close` and of `Recover`. |
| `Timeout` | 5 s | The time limit of one request, 10 s at most. |
| `MaxRetries` | `3` | The retries of one batch. |
| `MaxRetryWait` | 10 s | The longest `Retry-After` before a retry. For a longer time, the SDK drops the batch. |
| `OutagePause` | 60 s | The length of the outage pause, 1 s at least. |
| `MaxQueueSize` | `500` | The events that the queue keeps. A full queue drops the new events. |
| `MaxQueueBytes` | 10 MiB | The bytes of JSON that the queue keeps. |
| `DisableCompression` | `false` | `true` sends each body with no gzip. |
| `Transport` | the HTTP transport | A value with `Send(ctx, items)`, for example `MemoryTransport`. |

### The release

`go build` in a git checkout writes the commit into the binary. The SDK uses its first 7 characters as the release. `go run` and `go test` do not write the commit. Then the SDK reads `.git/HEAD` in the folder of the app. If your build has no `.git` folder, for example in a container, set `MOTHTRAP_RELEASE`.

### HTTPS and internal hosts

The URL must start with `https://`, because each request has the server key. The SDK accepts `http://` only for these hosts:

- `localhost`, and a name with no dot, for example the Docker Compose service `http://mothtrap:8080`.
- A name that ends in `.localhost`, `.test`, `.internal` or `.local`.
- A loopback or private address: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1` and `fc00::/7`.

Link-local addresses (`169.254.0.0/16`, `fe80::/10`) need `https://`. The SDK does no DNS lookup for this check. If a name with no dot goes to a public address in your network, use `https://`. The URL must have no user name and no password.

The SDK uses the certificates of the system, and the variables `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. A container image with no certificates, for example `scratch`, needs the file `/etc/ssl/certs/ca-certificates.crt`.

## Choose what to report

```go
err := mothtrap.Init(mothtrap.Options{
	IgnoreErrors:          []error{context.Canceled, sql.ErrNoRows},
	IgnoreMessages:        []string{"broken pipe"},
	IgnoreMessagePatterns: []*regexp.Regexp{regexp.MustCompile(`^Timeout after \d+ ms`)},
	IgnoreTransactions:    []string{"GET /health", "* /internal/*"},
})
if err != nil {
	log.Println(err)
}
```

For a rule of your own, use `BeforeSend`. It gets the error in `hint.Error` and the log record in `hint.LogRecord`:

```go
options.BeforeSend = func(event mothtrap.Event, hint *mothtrap.Hint) mothtrap.Event {
	if errors.Is(hint.Error, errCardDeclined) {
		return nil
	}
	return event
}
```

If an event is missing, set `MOTHTRAP_DEBUG=1` and read the cause in the log.

## Privacy defaults

By default, the SDK does not send:

- The email and the names of the user that `HandlerOptions.User` finds. The user of `SetUser` goes out as you give it, with no credentials.
- The request body, the cookies, the environment variables and the arguments of the functions.
- Request headers that are not in this list: `Accept`, `Accept-Language`, `Content-Type`, `Content-Length`, `Host`, `Origin`, `Referer`, `User-Agent` and `X-Request-Id`.

The IP address of the client goes out. To turn it off, set `DisableUserIP: true`.

The scrubber replaces passwords, tokens, API keys, card numbers and email addresses with `[Filtered]`, in keys and in text.

- The scrubber cannot find each secret, for example a short token in a URL path. Remove it in `BeforeSend`.
- In the user that you give, email addresses and phone numbers stay. See [Identify the user](#identify-the-user).
- `ScrubAllow` applies everywhere. Never give it the name of a credential.

[Privacy](docs/privacy.md) has all the rules. [Event data](docs/event-data.md) has the content and the size limits of an event.

## When Mothtrap is down

The SDK sends from a background goroutine, so your app does not wait. It tries a failed batch again, 3 times at most. Then it drops the events and sends nothing for 60 seconds (`OutagePause`). The events of this pause are lost, and the log has one line.

At the end of the program, the SDK waits 2 seconds at most (`ShutdownTimeout`). [Sending](docs/sending.md) has the action for each answer of the server.

## Troubleshooting

The SDK writes its problems to the standard error, with the prefix `[mothtrap]`. `Init` returns the problems of the configuration as an error.

| Log line, error, code or problem | Fix |
|---|---|
| "the SDK has no URL or no key" | Set `MOTHTRAP_URL` and `MOTHTRAP_KEY`, or the options `URL` and `Key`. |
| "the key is a browser key" | Use the server key (`mts_`). |
| "the key does not have the form mts_ plus 32 hex characters" | Copy the full server key again. |
| "the key has a space, a control character or a non-ASCII character" | Copy the key again, with no line break. |
| "the URL must start with https://" | Use `https://`, or an [internal host](#https-and-internal-hosts). |
| `invalid_key` | The key is wrong or rotated. Rotate the key on the Keys page, then use the new key. |
| `key_disabled` | Enable the key on the Keys page, or use another key. |
| `server_key_in_browser` | Find the proxy that adds an `Origin` header to the request. |
| `unknown_version`, or a `404` that is not from Mothtrap | Correct `MOTHTRAP_URL`, or update a server older than v0.4.0. |
| `rate_limited`, or "The server ... limits the events" | Raise the limit of the key, or lower `SampleRate`. |
| "The send to ... failed" | Read the cause in the line. The SDK sends again after the pause. |
| "certificate signed by unknown authority" | Install the certificates of the system in the container image. |
| "The SDK stopped before it sent ..." | Read the cause in the line. If the server is slow, raise `ShutdownTimeout`. |
| "The queue of the SDK is full" | Lower `SampleRate`, or raise `MaxQueueSize` or `MaxQueueBytes`. |
| An event is missing | Set `MOTHTRAP_DEBUG=1`, and read the cause. |
| The last events of a program are missing | Call `mothtrap.Close()` before the program ends, also before `os.Exit` and `log.Fatal`. |
| A panic is missing | Start the goroutine with [`mothtrap.Go`](#goroutines-and-jobs). |
| An event has no request and no user | Give the context of the request to the function, not `context.Background()`. |
| An event has no transaction | See [net/http](#nethttp). |
| The frames have no source lines | The SDK reads the source files from the disk. A server that has only the binary does not have them. |

## Support

| SDK | Go | Protocol | Oldest Mothtrap server |
|---|---|---|---|
| 0.1 | 1.25, 1.26, 1.27 | 1.4 | v0.4.0 |

## More

- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md) and [releases](docs/RELEASING.md)
- [Security](SECURITY.md)

## License

MIT. See [LICENSE](LICENSE).
