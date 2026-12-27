# PodKit examples

The [Compose counter](compose/README.md) builds a Go API from a Dockerfile and connects it to Nginx and Redis with the PodKit CLI.

## SDK examples

Each SDK example is a standalone Go program. Run these commands from the repository root with Go 1.27.5 or later.

```sh
export CGO_ENABLED=0
go run ./examples/oci --home ./state
go run ./examples/oci --home ./state --platform linux/amd64 -- uname -sm
go run ./examples/oci --home ./state --platform linux/arm64 -- uname -sm
go run ./examples/oci --home ./state -- sh -c 'cat /etc/alpine-release && id'
```

The examples share an Alpine 3.22 image cache under `./state`. The first run pulls the image if needed. Use `--home DIR` to choose a different directory.

| Example | What to try | Output |
| --- | --- | --- |
| [oci](oci/main.go) | Run `uname -sm` or pass a command after `--`. | `Linux aarch64` or `Linux x86_64` |
| [persist](persist/main.go) | Limit the writable layer of `sdk-counter` to 1 GiB, reopen it and read a file with `vm.Files`. | `visits=1`, then `visits=2` |
| [service](service/main.go) | Publish guest port 8080 on a free host TCP port and send an HTTP request. | `hello from PodKit` |
| [network](network/main.go) | Connect two guests on a temporary network using the DNS alias `api`. | `hello` |
| [archive](archive/main.go) | Save `alpine.tar`, run it directly and import it as `local/alpine:offline`. | `offline` |
| [snapshot](snapshot/main.go) | Restore a VM from `sdk.snap` and read `/tmp/message`. | `restored: hello` |

To see which state survives a restart, run the persistence example twice with the same home.

```sh
go run ./examples/persist --home ./state
go run ./examples/persist --home ./state
```

The counter lives in the container's writable layer under `state/containers/sdk-counter/`. Other examples use the same base image with their own writable layers.

## Try an example in a separate module

From the repository root, copy an example into a new module and point Go at your checkout.

```sh
root=$(pwd)
demo=$(mktemp -d)
cp examples/oci/main.go "$demo/"
cd "$demo"
go mod init example.org/demo
go mod edit -require=github.com/ClarkQAQ/podkit@v0.0.0 -replace=github.com/ClarkQAQ/podkit="$root"
go mod tidy
CGO_ENABLED=0 go run . --home "$root/state"
```

See the [Go SDK guide](../docs/sdk.md) for image handling, process control, networking and snapshots.
