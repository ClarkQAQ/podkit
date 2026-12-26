# Building and testing PodKit

Use Go 1.27.3 or later. Run the following commands from the repository root in a POSIX shell.

```sh
export CGO_ENABLED=0 GOWORK=off
go build -trimpath -o dist/podkit ./cmd/podkit
go mod verify
go vet ./...
go run ./tools/check
```

The [check tool](../tools/check/README.md) builds all six host targets, compiles the SDK examples as independent modules, exercises the CLI offline and runs the test suite on the current host. Once the Go modules and the test archive are cached, you can repeat the checks with `GOPROXY=off`.

For a separate run with Go's race detector, enable cgo on the host.

```sh
CGO_ENABLED=1 go test -race ./...
```

## Test fixture

PodKit ships without a Linux distribution. Tests and development tools use the [Alpine 3.24.4 aarch64 minirootfs](third-party.md#alpine-linux). On first use, the [fixture loader](../internal/testguest/alpine.go) downloads the archive, verifies its SHA-256 digest and caches it under `podkit/tests/` in the directory returned by `os.UserCacheDir()`.

For offline testing, point `PODKIT_TEST_ROOTFS` at a local copy of the original compressed archive.

```sh
export PODKIT_TEST_ROOTFS="$PWD/alpine-minirootfs-3.24.4-aarch64.tar.gz"
go test -count=1 ./internal/testguest ./internal/elf ./internal/linux
```

[Static tests](../internal/linux/static_test.go) generate ELF64 files directly. Dynamic tests use Alpine's BusyBox and musl. Tests for threading, USB and ALSA cross-compile Go clients for Linux arm64 and run them through the same execution engine.

## Images, networking and persistence

With the fixture available, the following tests run offline. They use an in-process registry to exercise platform selection, layer merging, caching, archive round trips and digest pinning. They also cover persistent containers, TCP and UDP forwarding, name resolution, cross-process traffic and network isolation.

```sh
go test -count=1 ./oci ./cmd/podkit ./internal/linux .
```

For a live check against Docker Hub, create a temporary PodKit home. The first command in the container saves its architecture to a file. The second reads it back with image pulls and guest networking disabled. Expect `aarch64`.

```sh
state=$(mktemp -d)
dist/podkit --home "$state" run --name demo alpine:3.22 sh -c 'cat /etc/alpine-release && uname -m >/tmp/arch'
dist/podkit --home "$state" run --name demo --pull never --network off alpine:3.22 cat /tmp/arch
```

To test a published TCP port, start Redis in the foreground.

```sh
dist/podkit --home "$state" run --name redis -p 16379:6379 redis:7-alpine
```

From another terminal, use a local `redis-cli` to check for `PONG`, write a key and shut down Redis after saving.

```sh
redis-cli -p 16379 PING
redis-cli -p 16379 SET marker saved
redis-cli -p 16379 SHUTDOWN SAVE
```

Run `dist/podkit --home "$state" start redis` in the original terminal. Once Redis is ready, `redis-cli -p 16379 GET marker` in the second terminal should return `saved`. Use `redis-cli -p 16379 SHUTDOWN SAVE` to stop it.

## Offline package installation

The [APK test](../tools/apk/main.go) verifies the package digest, installs `tree` from a read-only mount with guest networking disabled, then reopens the filesystem to check the package database and run the executable. It tests both file-backed and directory-backed storage.

```sh
curl -fLO https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/tree-2.3.2-r0.apk
go run ./tools/apk tree-2.3.2-r0.apk
```

To install other packages, set [`PODKIT_TEST_ROOTFS`](#test-fixture) and put the aarch64 APKs and their dependencies in `./packages/`.

```sh
dist/podkit --rootfs "$PODKIT_TEST_ROOTFS" --network off --memory 1024 \
  --data packages.ugfs --mount "$PWD/packages:/pkg:ro" -- \
  sh -c 'apk add --no-network --force-non-repository /pkg/*.apk'
```

## Benchmarks

```sh
go run ./tools/perf -pairs 16 > perf.json
```

The [benchmark guide](../tools/perf/README.md) explains the workloads, statistical methods and recorded results for sorting, gzip, short-lived processes, package queries and peak memory.

## Host coverage

| Host | Build with cgo disabled | Offline startup, interpreter and JIT | Networking, storage and snapshots |
| --- | --- | --- | --- |
| macOS arm64 | Passed | Passed natively | Passed natively |
| macOS amd64 | Passed | Passed under Rosetta | Passed under Rosetta |
| Linux arm64 / amd64 | Passed | Untested | Untested |
| Windows arm64 / amd64 | Passed | Untested | Untested |

The macOS runs exercised Alpine 3.22.8 and Redis 7.4.12. The Redis check used the image entrypoint, an ephemeral host port and a SIGTERM shutdown. After an offline restart, the same named container returned the saved value. Measuring native amd64 performance requires an x86-64 host.

## Device coverage

- On macOS arm64, VideoToolbox decoded H.264 in hardware and returned the pixels. Run `go test -v -count=1 ./device/video -run TestNativeReadback` to see the selected backend. The test skips hosts without a decoder.
- Linux arm64 guests exchanged data with emulated USB and ALSA devices. Audio tests cover playback, capture, cancellation and close. Physical USB, Bluetooth, serial, audio and camera devices remain untested.
