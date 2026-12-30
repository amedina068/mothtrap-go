# Event data

## Limits

- A value stops at depth 5, at 1,024 characters for each string and at 100 keys for each map, struct or list.
- An event has 1 MiB at most. If it is larger, the SDK removes data in this order: the fields of the errors, the request body, the old breadcrumbs, `extra` and the source lines.
- An event has 10 errors, 250 frames for each error, and 100 breadcrumbs at most.

## Values

The SDK copies each value at the time of the call. A later change of a map or of a struct does not change the event.

| Value | In the event |
|---|---|
| A struct | Its exported fields, with the names of the `json` tags. A field with `json:"-"` does not go out. |
| An error | Its type and its message, for example `*fs.PathError: open x: no such file or directory`. |
| A value with a method `String` or `MarshalText` | The result of the method. |
| A `time.Time` | A text in the form of RFC 3339. |
| A `[]byte` | Its text. If it is not UTF-8, its length, for example `[12 bytes]`. |
| A function or a channel | Its type. |
| A value that contains itself | `[Recursion]` |
| A value over a limit | `[Truncated]`, or its first part. |

CAUTION: A map that another goroutine changes at the same time stops the program. This is a rule of Go, and no SDK can catch it. Give a map to the SDK only when no other goroutine writes to it.

## Errors

- The type is the name of the Go type with no `*` and no package, for example `PathError`. The package is in `module`.
- The types of `errors.New`, `fmt.Errorf` and `errors.Join`, and of `github.com/pkg/errors`, say nothing about the error. Their type is `error`. The server groups the errors of Go by their message also.
- The SDK follows `Unwrap() error` and `Unwrap() []error`, for example of `errors.Join`. It sends 10 errors at most.
- An error of Go has no stack. The event has the stack of the call of `CaptureError`. Thus capture an error near the place where it occurs, or give it a clear message.
- If an error of the chain has a method `StackTrace()`, for example an error of `github.com/pkg/errors`, the event has this stack.
- The type of a panic is `panic`, or the type of the error if the value is an error. A fault of the Go runtime has the type `runtime.Error`, or its own type, for example `boundsError`.
- Your code can capture the same error at two places, for example in a handler and in a log line. If the two captures come in one second and in one scope, the SDK sends one event.

## Frames

- The function is the name that the Go runtime gives, for example `(*Cart).Total` or `main.func1`. The package is in `module`.
- Before Go 1.27, the name of a closure can start with the name of its caller, for example `main.Run.func1`. The SDK finds the true package in the file name. After an update to Go 1.27, such an error can become a new issue.
- The file of your app is relative to the folder of the module. The file of a dependency is `<module>@<version>/<file>`. The file of the standard library is `$GOROOT/src/<package>/<file>`. These names are the same with `-trimpath` and without it.
- A frame of your app has source lines when the source file is on the disk of the server. A frame of a dependency or of the standard library has none.
- An entry of `InAppExclude` wins over an entry of `InAppInclude`. If a frame matches no entry, the server decides. An entry is the start of a package path, for example `github.com/acme`, or the start of an absolute file path.
- The flag `-ldflags=-s -w` does not remove the names and the lines of the frames.

## The id

`CaptureError` and the other functions return the id of the event, for example for an error page. They return an empty text when the event does not go out. An event with an id can still get lost when the send fails.
