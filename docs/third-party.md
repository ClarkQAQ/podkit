# Third-party software and licenses

PodKit is released under the [MIT License](../LICENSE).

## Go dependencies

PodKit uses [go-containerregistry](https://github.com/google/go-containerregistry) for OCI images and [gVisor](https://github.com/google/gvisor) for the guest network stack. Both projects use the [Apache License 2.0](licenses/LICENSE-APACHE-2.0).

The CLI uses [BuildKit](https://github.com/moby/buildkit) to parse Dockerfiles, [patternmatcher](https://github.com/moby/patternmatcher) to apply ignore rules and [compose-go](https://github.com/compose-spec/compose-go) to load Compose projects. All three use the [Apache License 2.0](licenses/LICENSE-APACHE-2.0).

The x86-64 decoder uses [golang.org/x/arch](https://pkg.go.dev/golang.org/x/arch/x86/x86asm) under the [Go BSD license](https://go.googlesource.com/arch/+/refs/heads/master/LICENSE).

See [go.mod](../go.mod) for module versions and [go.sum](../go.sum) for checksums. Run `go list -m all` from the repository root for the full module list.

## Alpine Linux

Tests and development tools use the [Alpine 3.24.4 aarch64 minirootfs](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz) and [x86_64 minirootfs](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz) as [external test fixtures](build.md#test-fixture). PodKit does not bundle Alpine Linux.
