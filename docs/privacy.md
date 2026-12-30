# Privacy

[Privacy defaults](../README.md#privacy-defaults) has the short list. This page has the rules of the scrubber.

## The user

[Identify the user](../README.md#identify-the-user) has the main rules.

- The user that your code gives to `SetUser` goes out complete. The SDK takes away only the credentials: the rules for the keys and the values of this page apply, but not the rule for email addresses.
- The user of `HandlerOptions.User` has only its `ID`. `SendUserEmail` and `SendUserName` add the other fields.
- If the `ID` of `HandlerOptions.User` is an email address, it goes out only with `SendUserEmail`.
- The events of a request have the IP address of the client. To turn it off, set `DisableUserIP: true`, or add `ip_address` to `ScrubFields`.
- After `SetUser(ctx, mothtrap.User{})`, the event has only the IP address of the request.

## The request

- `Authorization`, `Cookie` and `Proxy-Authorization` go out only if you add them to `RequestHeaders`. The scrubber still filters their credentials.
- `X-Forwarded-For` goes out only with its name in `RequestHeaders`.
- The SDK never reads the body for itself. It copies the part that your handler reads.
- A long part of a URL path becomes `[Filtered]` when it looks like a token. A UUID stays. A shorter token stays. If your routes have short tokens, remove them in `BeforeSend`.

## Errors and values

- By default, only these exported fields of an error go out: `Code`, `Errno`, `Number`, `Op`, `Syscall`, `Status`, `StatusCode`, `SQLState` and `PgCode`. Upper case and `_` make no difference. A text of more than 64 characters stays in the app.
- `SendErrorFields` sends all the exported fields of an error. It never sends a request, a response, a header, a body, a configuration, a query or its arguments.
- An unexported field never goes out, unless a method such as `Error()` or `String()` writes it into a text.
- The SDK never sends the arguments and the local variables of a function.

## Source lines

If the source files are on the disk of the server, each frame of your app has its source line and the lines around it. The scrubber reads them. To send no source lines, set `ContextLines: -1`.

## Keys that the scrubber filters

The SDK has the rules of the Mothtrap server, and some more. The tests of the SDK run the cases of the server.

The value of a sensitive key becomes `[Filtered]`. Upper case, `-`, `_` and camel case make no difference, for example `dbPass`.

| Rule | Words |
|---|---|
| The key contains the word | `password`, `token`, `secret`, `session`, `cookie`, `signature`, `jwt`, `bearer`, `credential`, `passcode` and more |
| The word is a whole part of the key, for example `otp_code` | `sig`, `otp`, `pin`, `sid`, `cvc` |
| The word is the last part of the key | `pass` |

These values stay:

- `true`, `false`, nil and an empty value.
- The value of a usual key, for example `author`, `className`, `secretary` and `status_code`.
- The value of a key that tells about a secret, when the value looks like no secret. Examples are `token_type: "bearer"`, `max_tokens: 4096` and `session_driver: "redis"`.

`ScrubFields` adds words. `ScrubAllow` keeps the exact name of a key, and upper case, `-` and `_` do not count. If a name is in both options, the scrubber filters it. The rules for the values still apply to an allowed key.

## Values that the scrubber filters

These rules apply to each text of the event, also to the log messages and the source lines.

- Card numbers with a correct check digit.
- Email addresses. In the user, an email address stays.
- `Bearer` tokens, `Basic` credentials, JSON Web Tokens, Mothtrap keys, and bcrypt and Argon2 hashes.
- The password in a URL. `https://ana:password@host` becomes `https://ana:[Filtered]@host`. A token in the place of the user also becomes `[Filtered]`, for example in `https://TOKEN:x-oauth-basic@github.com`.
- The secret in a webhook URL, for example of Slack, Discord or Telegram.
- The keys of Stripe, OpenAI, Anthropic, GitHub, AWS, Slack, Google and GitLab, and private keys in PEM form.
- The value after a sensitive key: `key=value`, `"key": "value"`, `--password=x` and `--password x`.
- The value of a placeholder with a sensitive name, for example `{password}`.
- The password of a login with no scheme, for example in `admin:password@proxy:8080` and `//admin:password@proxy`. The text `queue:emails@redis` stays.
- A random text of 16 or more characters, or a hash of 32 or more characters, under the name `key` or `code`.
- A percent-encoded secret in the request, for example `next=https%3A%2F%2Fh.test%2F%3Ftoken%3DTOKEN` in a query.
- In a source line, a text in quotes after the name of a secret and a comma, for example in `Set("X-Api-Key", "abc123")`.

If a rule fails, the text becomes `[Filtered]`, and the event still goes out.

## The limit for one event

Your app waits while the rules read an event, so the rules read a limited number of characters:

| Part | Limit |
|---|---|
| The data that your app gives | about 200,000 characters |
| The body of the request | 50,000 characters more |
| The other data of the request, for example the headers | 30,000 characters more |

A text that does not fit becomes `[Truncated]`. The rules also stop after 0.5 seconds. A usual event is far below the limits.

## What the scrubber does not find

- A secret with no known form, for example `the password is x`.
- A login with no scheme and no port before a host with no dot, for example `admin:x@proxy`.
- The user name in a URL with a password, if the name does not look like a token.
- The value of a percent-encoded key in a text that is not in the request, for example `token%3DTOKEN` in a log message.
- A short token in a URL path.
- A value in a table, for example in CSV text.

Remove these values in `BeforeSend`.

The Mothtrap server applies its own rules to each event.

## The key

The server key is only in the `Authorization` header. It is in no log line and in no error. `fmt`, `encoding/json` and `log/slog` show `[Filtered]` for the key of `mothtrap.Options`.

CAUTION: Do not keep a `mothtrap.Options` value with a key in an unexported field of your own struct. If you print this struct with `%+v`, `fmt` cannot call the methods that hide the key. Set the key with `MOTHTRAP_KEY`.
