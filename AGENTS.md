# Repository Guidelines

## Project structure

- `podkit.go` at the repository root defines the Go SDK. `cmd/podkit/` implements the CLI.
- `oci/` manages images and containers. `network/`, `storage/` and `device/` handle networking, storage and devices, respectively.
- `internal/linux/` implements Linux system calls. `internal/arm64/` and `internal/x86/` execute guest instructions. `internal/vfs/` manages the virtual filesystem.
- `examples/` contains SDK and Compose examples. The guides are in `docs/` and the logos are in `docs/assets/`.

## Build and run locally

Use the Go version specified in `go.mod`. From the repository root, build the CLI and run Alpine.

```sh
export CGO_ENABLED=0 GOWORK=off
go build -trimpath -o dist/podkit ./cmd/podkit
dist/podkit --home ./state run alpine:3.22 uname -sm
```

The first run pulls the Alpine image. PodKit stores its data in `./state/`. Expect `Linux aarch64` or `Linux x86_64` as output.

## Code style and naming

- Indent with tabs. Format modified Go files with `gofmt -w` and run `go vet ./...` for static analysis.
- Use UpperCamelCase for exported names and lowerCamelCase for unexported names. Preserve the capitalization of abbreviations in names such as `VM` and `RootFS`.
- Use filename suffixes for platform-specific implementations, as in `platform_darwin_amd64.go`.

## Testing

Use the standard library's `testing` package. Place `*_test.go` files alongside the code they test. Name each test after the behavior it covers using the `TestXxx` convention. Keep test fixtures in the package's `testdata/` directory and isolate temporary container data with `t.TempDir()`.

- `go test -count=1 ./cmd/podkit -run '^TestComposeLifecycle$'` runs only the Compose lifecycle test.
- `go test -count=1 ./...` runs tests for all packages without reusing cached results.
- `go run ./tools/check` builds for six host platforms, verifies the SDK examples and CLI on both Linux guest architectures, then runs the full test suite.

The repository has no minimum code coverage requirement. Add regression tests for bug fixes. Test changes to the shared runtime on both arm64 and amd64. Guest tests download and cache the Alpine root filesystem on first use. For offline setup, see the [build and test guide](docs/build.md#test-fixture).

## Commits and pull requests

Summarize the change on the first line of the commit message in English, using the imperative mood. For example, `Fix default apk, apt and pacman installation paths`.

In each pull request, explain why the change is needed and how it affects behavior. Include the verification commands and their results. Link to related issues when applicable. For changes to CLI output, include a reproducible command and sample output.
