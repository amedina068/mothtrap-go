# Changelog

All notable changes to the module `github.com/amedina068/mothtrap-go` and to its adapter for Gin are in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The modules use [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-29

The first version. It needs Go 1.25 or later and a Mothtrap server of version v0.4.0 or later. The adapter for Gin needs Go 1.26 or later.

### Added

- `Init`, `Close` and `Flush`, with the options of the other Mothtrap SDKs.
- `CaptureError` with the linked errors of `Unwrap() error` and `Unwrap() []error`, `CaptureMessage`, `CaptureMessageWith`, `CaptureEvent` and `CapturePanic`.
- `Recover` for the panic of `main`, and `Go` for a goroutine that sends its panic.
- Scopes in the `context.Context`: `NewScope`, `NewIsolationScope`, the user, the tags, the contexts, the breadcrumbs, the fingerprint, the transaction and the level.
- `Handler` for `net/http`, with the route, the request and the address of the client.
- `NewSlogHandler` for `log/slog`.
- The module `github.com/amedina068/mothtrap-go/gin` for Gin.
- The same file names in the frames with `-trimpath` and without it.
- A queue with a limit, retries, gzip, and a pause of 60 seconds when the server is down.
- A scrubber with the rules of the Mothtrap server. It removes passwords, tokens, keys, card numbers and email addresses.
- `MemoryTransport` for the tests of an app.
