# Sending

The SDK sends from one background goroutine. It sends a batch at 50 events, at 1 MiB of JSON, 5 seconds after the first event, or at `Flush()`. The goroutine starts with the first event, and it ends at `Close()`.

## Answers of the server

| Answer | What the SDK does |
|---|---|
| `202`, `422` | Done. It never sends a rejected event again. It logs the number of rejected events. |
| A network error, a timeout, `408`, `500`, `502`, `503`, `504` | Tries again 3 times, after a random wait of up to 1, 2 and 4 seconds, or after `Retry-After`. Then an outage pause starts. |
| Another `5xx`, for example `522` of a proxy | Starts an outage pause. |
| A `2xx` or a redirect that is not from Mothtrap | Starts an outage pause. The SDK never follows a redirect. |
| `401`, `403`, `404`, `405` with no Mothtrap error code | Starts an outage pause. |
| `401`, `403`, `404`, `405` with a Mothtrap error code | Turns off for 10 minutes and logs one line. |
| `429` | Waits for `Retry-After` when it is `MaxRetryWait` or less, then tries again. For a longer time, it drops the batch and the new events until the end of the time. |
| `413` | Splits the batch in two halves one time. |
| `400`, `415` | Drops the batch and logs one line. |

The requests and the waits of one batch take 15 seconds at most.

## The outage pause

1. The SDK drops the events in the queue. It never sends them later.
2. During the pause, it drops each new event and opens no connection.
3. After the pause, the next send is one request with no retry. If it fails, a new pause starts.

If the server asks for a longer wait, the longer wait applies. The start of a pause writes one line:

```text
[mothtrap] The send to errors.example.com failed. The cause is the answer 503 cannot_store. The SDK drops all events for 60 seconds.
```

## The end of the program

`Close()` waits for `ShutdownTimeout` at most. During a pause, it does not wait. If events are left, the SDK writes one line:

```text
[mothtrap] The SDK stopped before it sent 3 events to errors.example.com. The cause is a timeout. The SDK does not send them later.
```

`Recover()` and `mothtrap.Go` wait for the same time when a panic ends the program. A deferred `Close()` after such a panic does not wait a second time.

These programs end with no call of `Close()`, so the queued events are lost:

- A program that calls `os.Exit` or `log.Fatal`.
- A program that a signal ends. See [Signals](../README.md#signals).
- A program with a panic in a goroutine that starts with `go`.
- A program with a fatal error of the Go runtime, for example `concurrent map writes`. No code can catch it.

A serverless function can stop between two calls. Call `mothtrap.Flush()` at the end of each call.

## The connection

- The time limit of one request is `Timeout`. It includes the connection, the TLS handshake and the answer.
- The SDK uses its own HTTP client. A change of `http.DefaultTransport` has no effect on it.
- The SDK keeps one idle connection open for a short time.

## The work in the goroutine of your app

Your app builds each event in its own goroutine. This part reads the stack and the source lines, copies the values and removes the secrets. It also runs `BeforeSend`, `BeforeBreadcrumb` and the methods of your values, for example `Error()`, `String()` and `MarshalText()`.

All the method calls of one event share 0.1 seconds. After that, each other value becomes `[Truncated]`. The SDK cannot stop one slow method call.

The SDK catches a panic in your methods and in your functions. A capture inside of one of them does nothing, so a method that logs an error cannot start a loop.
