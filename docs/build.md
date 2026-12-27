# Building and testing PodKit

To build a container image with PodKit, see [Build and Compose](build-compose.md).

Use Go 1.27.5 or later. Run the following commands from the repository root in a POSIX shell.

```sh
export CGO_ENABLED=0 GOWORK=off
go build -trimpath -o dist/podkit ./cmd/podkit
go mod verify
go vet ./...
go run ./tools/check
```

The [check tool](../tools/check/README.md) builds macOS, Linux and Windows binaries for arm64 and amd64. On the current host, it compiles the SDK examples as independent modules, runs the examples and offline CLI checks with both Linux guest architectures, and runs the Go tests. Once the Go modules and both test archives are cached, you can repeat the checks with `GOPROXY=off`.

For a separate run with Go's race detector, enable cgo on the host.

```sh
CGO_ENABLED=1 go test -race ./...
```

## Test fixture

PodKit ships without a Linux distribution. Tests and development tools use [Alpine 3.24.4 aarch64 and x86_64 minirootfs archives](third-party.md#alpine-linux). On first use, the [fixture loader](../internal/testguest/alpine.go) downloads the archive, verifies its SHA-256 digest and caches it under `podkit/tests/` in the directory returned by `os.UserCacheDir()`.

For offline testing, provide both original compressed archives.

```sh
export PODKIT_TEST_ROOTFS_AMD64="$PWD/alpine-minirootfs-3.24.4-x86_64.tar.gz"
export PODKIT_TEST_ROOTFS="$PWD/alpine-minirootfs-3.24.4-aarch64.tar.gz"
go test -count=1 ./internal/testguest ./internal/elf ./internal/linux
```

[Static tests](../internal/linux/static_test.go) generate ELF64 files directly. Dynamic tests use Alpine's BusyBox and musl. Tests for threading, USB and ALSA cross-compile Go clients for Linux arm64 and amd64 and run them through the same execution engine.

## Images, networking and persistence

With the fixture available, the following tests run offline. They use an in-process registry to exercise platform selection, layer merging, caching, archive round trips and digest pinning. They also cover persistent containers, TCP and UDP forwarding, name resolution, cross-process traffic and network isolation.

```sh
go test -count=1 ./oci ./cmd/podkit ./internal/linux .
```

For a live check against Docker Hub, create a temporary PodKit home. The first command in the container saves its architecture to a file. The second reads it back with image pulls and guest networking disabled. Expect `aarch64` for a Linux arm64 guest or `x86_64` for a Linux amd64 guest.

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
dist/podkit --platform linux/arm64 --rootfs "$PODKIT_TEST_ROOTFS" --network off --memory 1024 \
  --data packages.ugfs --mount "$PWD/packages:/pkg:ro" -- \
  sh -c 'apk add --no-network --force-non-repository /pkg/*.apk'
```

## Optional FFmpeg and Playwright checks

Use the arm64 [test fixture](#test-fixture) and the CLI built above. Prepare the disks once with network access and npm on the host.

```sh
work=$(mktemp -d)
export PODKIT_TEST_ROOTFS="$work/alpine.tar.gz"
export PODKIT_TEST_FFMPEG_DISK="$work/ffmpeg.ugfs"
export PODKIT_TEST_PLAYWRIGHT_DISK="$work/browser.ugfs"
export PODKIT_TEST_PLAYWRIGHT_CORE="$work/node_modules/playwright-core"
curl -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz -o "$PODKIT_TEST_ROOTFS"
dist/podkit --platform arm64 --rootfs "$PODKIT_TEST_ROOTFS" --memory 2048 \
  --data "$PODKIT_TEST_FFMPEG_DISK" -- apk add --no-cache ffmpeg
dist/podkit --platform arm64 --rootfs "$PODKIT_TEST_ROOTFS" --memory 2048 \
  --data "$PODKIT_TEST_PLAYWRIGHT_DISK" -- apk add --no-cache nodejs chromium-headless-shell
npm install --prefix "$work" playwright-core@1.66.1
```

Each test runs offline on a temporary copy of its disk with two guest CPUs and 2 GiB of memory. Use `--memory 2048` for manual runs too. The default 256 MiB can exhaust memory during 720p encoding.

Tests skip when their disk variable is unset. Omit `PODKIT_TEST_PLAYWRIGHT_CORE` if the guest already has `/node_modules/playwright-core`.

```sh
go test -v -count=1 ./cmd/podkit -run '^(TestFFmpegTranscode|TestPlaywrightChromium)$'
```

- FFmpeg transcodes a one-second clip with its default MP4 settings. FFprobe decodes the output and counts H.264 and AAC frames.
- [Playwright](../cmd/podkit/testdata/playwright.cjs) runs inside the guest, loads a page over loopback and checks its JavaScript result. The Go test decodes the PNG and verifies its dimensions and two pixel colors. To test the full browser, install `chromium` in place of `chromium-headless-shell`. Launch can take longer with the full browser, so the test allows 120 seconds.

## ABI and performance checks

```sh
go run ./tools/abi/coverage -strict -out /tmp/podkit-syscalls.csv
go run ./tools/perf -guest arm64 -pairs 16 > /tmp/perf-arm64.json
go run ./tools/perf -guest amd64 -pairs 16 > /tmp/perf-amd64.json
```

The [ABI guide](../tools/abi/README.md) explains how to audit syscall dispatch and compare guest behavior with native Linux. The [benchmark guide](../tools/perf/README.md) covers JIT and interpreter timings, shell workloads, peak memory and multicore scaling.

## Device tests

```sh
go test -v -count=1 ./device/usb -run '^TestAlpineUSB$'
go test -v -count=1 ./device/media -run '^TestALSAFromGuest$'
go test -v -count=1 ./device/video -run '^TestNativeReadback$'
```

The USB and ALSA tests run guest clients on both architectures with emulated devices. The video test logs the host's H.264 decoder and skips the check if no decoder is available.
