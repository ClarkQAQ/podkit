# Build and test checks

Run the check tool from the repository root.

```sh
CGO_ENABLED=0 GOWORK=off go run ./tools/check
```

The tool sets `CGO_ENABLED=0` and `GOWORK=off` for each Go subprocess. The first run may download Go modules and the Alpine 3.24.4 minirootfs archives for aarch64 and x86_64. To work offline, point `PODKIT_TEST_ROOTFS` and `PODKIT_TEST_ROOTFS_AMD64` at the respective original tar.gz files. The loader verifies both SHA256 checksums.

1. **SDK examples.** Build each of the [six examples](../../examples/README.md) in a temporary Go module with a local replacement for PodKit. Verify that the binaries exclude both fixture archives and that the examples have no dependency on the internal fixture loader. Run each example on both guest architectures with separate temporary image caches to test OCI commands, archives, snapshots, HTTP port forwarding and network aliases. Run the persistence example twice and check that its counter advances from 1 to 2.
2. **Cross-compilation.** Build all packages for macOS, Linux and Windows on arm64 and amd64. Execute binaries only for the current host.
3. **Offline CLI.** Test both Linux guest architectures on the current host. Launch each command in an empty directory with guest networking disabled. Boot from a root filesystem archive, an SDK-exported image, an imported tag and a snapshot. Check the guest release and architecture, standard streams, nonzero exit status and the interpreter's default shell.
4. **Module tests.** Run `go test -mod=readonly -count=1 ./...` on the host with test result caching disabled.

The tool removes its temporary modules and build outputs on exit and returns a nonzero status if any check fails.

## Optional package manager integration

Both tests use fresh, unnamed containers and the mirrors configured in each
image. The Arch Linux ARM case initializes the rootfs keyring first.

`TestPackageManagers` refreshes indexes, installs `tree`, queries the package
and runs the binary. `TestPackageLifecycle` installs curl, Git, Python, Node.js
and nginx. It commits and clones a Git repository, queries SQLite, runs a
JavaScript timer and fetches a response from a local nginx worker with curl.
It requests upgrades, repeats the checks, then verifies removal by package
and executable. Mirrors may already have supplied the latest versions during
installation. On Arch, pacman depends on curl, so the test keeps system curl
installed and removes the other four packages.

```sh
export PODKIT_TEST_PACKAGES_HOME="$(mktemp -d)"
for arch in arm64 amd64; do
  for image in alpine:3.24.4 debian:13 ubuntu:24.04; do
    go run ./cmd/podkit --home "$PODKIT_TEST_PACKAGES_HOME" pull --platform "$arch" "$image"
  done
done
go run ./cmd/podkit --home "$PODKIT_TEST_PACKAGES_HOME" pull --platform amd64 archlinux:base
go run ./cmd/podkit --home "$PODKIT_TEST_PACKAGES_HOME" import --platform arm64 ArchLinuxARM-aarch64-latest.tar.gz local/archlinuxarm:latest
CGO_ENABLED=0 go test -count=1 -timeout=20m ./cmd/podkit -run '^TestPackageManagers$'
CGO_ENABLED=0 go test -count=1 -timeout=25m ./cmd/podkit -run '^TestPackageLifecycle$'
```

## Optional Redis integration

Populate a test store with both variants of the official Redis image. The test starts the two servers, sends `PING`, `SET` and `GET` through independent guest loopback connections, then checks that `SHUTDOWN NOSAVE` exits cleanly. The test uses only cached images and publishes no host ports.

```sh
export PODKIT_TEST_REDIS_HOME="$(mktemp -d)"
for arch in arm64 amd64; do
  CGO_ENABLED=0 go run ./cmd/podkit --home "$PODKIT_TEST_REDIS_HOME" pull --platform "$arch" redis:7-alpine
done
CGO_ENABLED=0 go test -count=1 ./oci -run '^TestRedisPlatforms$'
```
