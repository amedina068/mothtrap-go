# Contributing

Send an issue about this SDK to this repo. Send an issue about the protocol to [mothtrap-protocol](https://github.com/amedina068/mothtrap-protocol).

Do not open a public issue for a security problem. [SECURITY.md](SECURITY.md) has the steps for a private report.

## Setup

You need Go 1.26 or later, Node 22.12 or later, and git. The SDK itself also accepts Go 1.25.

```sh
git clone https://github.com/amedina068/mothtrap-go.git
cd mothtrap-go
scripts/fetch-protocol.sh
```

`scripts/fetch-protocol.sh` clones the mothtrap-protocol tag of `.protocol-ref` into `.mothtrap-protocol/`. The tests use its JSON Schema, and the contract suite uses its reference server.

The repo has three modules:

| Folder | Module |
|---|---|
| `.` | The SDK. It has no dependencies. |
| `gin` | The adapter for Gin. |
| `examples` | The tests of the code in the README and in `docs/`. It has no release. |

The modules `gin` and `examples` have a `replace` line, so they always use the code of this checkout. For an editor that needs a workspace, run `go work init . ./gin ./examples`. Git ignores the file `go.work`.

## Checks

CI runs these checks. Run them before you open a pull request:

| Check | Command |
|---|---|
| Tests of each module | `go test -race ./...`, also in `gin` and in `examples` |
| Fast tests, with no real builds | `go test -short ./...` |
| Format, `go vet`, staticcheck and govulncheck | `scripts/lint.sh` |
| No dependencies in the core | `scripts/check-no-dependencies.sh` |
| Version and changelog | `scripts/check-version.sh` |
| Pinned actions | `scripts/check-action-pins.sh` |
| Contract suite | `node .mothtrap-protocol/contract/runner/run.mjs --root .` |

To test with another Go version, use for example `GOTOOLCHAIN=go1.25.0 go test ./...`.

If a test of an event fails, set `MOTHTRAP_TEST_EVENTS=1` to print the full event.

## Rules of the SDK

- The SDK obeys [`PROTOCOL.md`](https://github.com/amedina068/mothtrap-protocol/blob/main/protocol/PROTOCOL.md).
- It never panics into the app, and it never waits for the network, except in `Flush`, `Close` and `Recover`.
- It calls the methods and the functions of the app only through `appCalls` or `safely`. They catch a panic.
- It sends no personal data by default, except the id and the IP address of the user.
- The core has no dependencies. An adapter for a framework is a module of its own.
- `internal/scrub/testdata/filter-cases.json` is a copy of the cases of the server. Do not change a case here.

## Pull requests

- Make one fix or one feature in each pull request.
- Add tests for each change.
- Add an entry to the `Unreleased` section of `CHANGELOG.md` for each change that a user can see.
- Write the docs with short sentences and active voice. A test compiles each Go block of the README and of `docs/`.
- Use conventional commits, for example `fix(sender): read Retry-After as an HTTP date`.
- Pin each GitHub Action to a full commit SHA, with the version in a comment.

[docs/RELEASING.md](docs/RELEASING.md) has the release steps.
