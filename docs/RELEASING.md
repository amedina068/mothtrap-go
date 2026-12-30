# Releasing mothtrap-go

Go reads a module directly from its git tag. A release is two tags on the same commit of `main`: `vX.Y.Z` for the SDK and `gin/vX.Y.Z` for the adapter. `release.yml` checks the tags and makes the GitHub release.

CAUTION: A tag is public at once, and the Go module proxy keeps its content for ever. Never move and never delete a tag. If a release has a fault, make a new version.

## Make a release

1. Make sure that CI and Contract are green on `main`.
2. In a pull request, change the version in `version.go`.
3. In the same pull request, change the version of `github.com/amedina068/mothtrap-go` in the `require` block of `gin/go.mod` and of `examples/go.mod`. In `examples/go.mod`, also change the version of the adapter.
4. In the same pull request, move the `Unreleased` entries of `CHANGELOG.md` to a new section `## [x.y.z] - YYYY-MM-DD`. Keep an empty `## [Unreleased]` section above it.
5. If the release starts a new `0.x` line, update the support table of `README.md`.
6. Run `scripts/check-version.sh x.y.z`.
7. Merge the pull request.
8. Make sure that CI and Contract are green for the merge commit.
9. Tag the merge commit on `main` and push the two tags in one command:

   ```sh
   git tag vX.Y.Z
   git tag gin/vX.Y.Z
   git push origin vX.Y.Z gin/vX.Y.Z
   ```

10. Make sure that `release.yml` is green. Its jobs run in this order:
    1. `version` checks the two tags, the code and the changelog.
    2. `ci` and `contract` run all the checks and tests.
    3. `release` makes the GitHub release with the section of the changelog.
11. Install the new version in an empty module. This step also tells the module proxy and pkg.go.dev about the version:

    ```sh
    cd "$(mktemp -d)"
    go mod init example.com/check
    go get github.com/amedina068/mothtrap-go@vX.Y.Z
    go get github.com/amedina068/mothtrap-go/gin@vX.Y.Z
    ```

A version with a suffix, for example `v0.2.0-beta.1`, is a pre-release. `go get` does not select it without its full version.

## The replace line of the adapter

`gin/go.mod` has the line `replace github.com/amedina068/mothtrap-go => ../`. It stays in a release. Go ignores the `replace` lines of a dependency, so an app gets the version of the `require` block. Thus this version must exist: `scripts/check-version.sh` makes sure that it is the version of the code.

## A version with a fault

If nobody must use a version, add a `retract` line to `go.mod` in the next version. Write the reason in a comment:

```text
retract v0.1.1 // The scrubber does not find a private key.
```

## The protocol tag

`.protocol-ref` has the tag of [mothtrap-protocol](https://github.com/amedina068/mothtrap-protocol) that the tests use. To use a new tag, change this file in a pull request.
