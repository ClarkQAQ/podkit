<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="360" alt="PodKit">
  </picture>
</p>

<p align="center"><strong>Run OCI containers from your terminal or your Go app.</strong></p>

<p align="center">
  <a href="docs/cli.md">CLI guide</a> ·
  <a href="docs/sdk.md">Go SDK</a> ·
  <a href="examples/README.md">Examples</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

PodKit is a daemonless container runtime written in Go. It runs Linux arm64 and amd64 programs inside the same Go process. You can start a database from the command line or give a Go test its own Linux environment without installing Docker or booting a Linux kernel.

The CLI and SDK share an image cache. Each container gets its own writable filesystem, process table and network stack.

## Quick start

Build from the repository root with **Go 1.27.5 or later**. The commands below use a POSIX shell.

```sh
CGO_ENABLED=0 go build -o podkit ./cmd/podkit
./podkit run alpine:3.22 echo meow
```

The first run pulls Alpine and prints `meow`. Run it again with `--pull never` to use only the local cache.

```sh
./podkit run --pull never alpine:3.22 uname -sm
# Linux aarch64 / Linux x86_64
```

PodKit stores images, containers and networks in `~/.podkit`. To keep them in a project directory, pass [`--home ./state`](docs/cli.md#choose-where-data-lives) before the command.

## Build and run a Compose project

Build a Go API in a Linux container, then run it behind Nginx with Redis on a separate network. The [counter example](examples/compose/README.md) stores visits in a named volume.

```sh
./podkit build -t counter:dev examples/compose/api
./podkit compose -p counter -f examples/compose/compose.yaml up -d
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:8080/
./podkit compose -p counter -f examples/compose/compose.yaml down
```

You can skip the first command. Compose builds a missing local image from its source directory. After editing the source, use [`up -d --build`](docs/build-compose.md) to rebuild and apply the change.

## Connect two containers

Start Redis in the background and wait for `PONG`. Set a key with `exec`, then read it from a second container. The built-in `podkit` network resolves `db` by name, so the client can reach Redis without a published port.

```sh
./podkit run -d --name db redis:7-alpine
for attempt in 1 2 3 4 5; do
  ./podkit exec db redis-cli PING 2>/dev/null && break
  sleep 1
done

./podkit exec db redis-cli SET greeting meow
./podkit run redis:7-alpine redis-cli -h db GET greeting
# meow
```

Each detached container runs in its own host process. Use `./podkit exec -it db sh` to open a shell. A named container keeps its writable layer, launch settings and original image digest across restarts.

```sh
./podkit stop db
./podkit start -d db
./podkit ps
```

When you're finished, stop the container and remove its writable layer. The Redis image stays cached.

```sh
./podkit stop db
./podkit rm db
```

## Run a command from Go

Save this program as `demo/main.go` in the PodKit checkout. `oci.Pull` downloads Alpine if it's missing from the local cache. The program then opens the image and runs a shell command inside it.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	image, err := oci.Pull(ctx, "alpine:3.22", oci.Options{})
	if err != nil {
		return err
	}
	defer image.Close()

	vm, err := podkit.Open(ctx, podkit.Config{Image: image})
	if err != nil {
		return err
	}
	defer vm.Close()

	cmd := vm.Entrypoint("sh", "-c", "uname -sm && echo meow")
	result, err := vm.Exec(ctx, cmd, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	fmt.Print(string(result.Stdout))
	return nil
}
```

Run it from the repository root. To use PodKit in your own Go module, see the [standalone example](examples/README.md#try-an-example-in-a-separate-module).

```sh
CGO_ENABLED=0 go run ./demo
# Linux aarch64 / Linux x86_64
# meow
```

## Compatibility

PodKit builds for macOS, Linux and Windows on arm64 and amd64. Multi-platform images default to the host architecture. Pass `--platform linux/arm64` or `--platform linux/amd64` per container. Both guest architectures support native JIT execution and multithreading. Use `--cpus 1` to run a single virtual CPU. The runtime implements a subset of the Linux user ABI. Programs that need Linux namespaces or unsupported kernel features may fail. See [how PodKit works](docs/runtime.md) and [how to test both architectures](docs/build.md).

## Documentation

- [CLI guide](docs/cli.md) — manage containers, publish TCP and UDP ports, and move images between machines.
- [Build and Compose](docs/build-compose.md) — build images, update services and manage project volumes.
- [Go SDK](docs/sdk.md) — run processes, connect services, mount files and take snapshots.
- [Runnable examples](examples/README.md) — explore persistence, networking and offline images.
- [Build and test](docs/build.md) · [Benchmarks](tools/perf/README.md) · [Third-party notices](docs/third-party.md)

## License

[MIT](LICENSE)
