# Third-party software and licenses

PodKit is released under the [MIT License](../LICENSE). Retained upstream code carries [Pooya Parsa's MIT notice](licenses/LICENSE-MIT).

## Go dependencies

PodKit uses [go-containerregistry v0.22.1](https://github.com/google/go-containerregistry/tree/v0.22.1) for image references, registry requests and layer decompression. It is licensed under [Apache 2.0](https://github.com/google/go-containerregistry/blob/v0.22.1/LICENSE). The publishers of the images you pull provide their contents.

See [go.mod](../go.mod) for module versions and [go.sum](../go.sum) for checksums. Run `go list -m all` from the repository root for the full module list.

## Alpine Linux

Tests and development tools use the [Alpine 3.24.4 aarch64 minirootfs](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz) and its [SHA-256 checksum](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz.sha256). The archive stays outside the repository and the CLI binary.

The archive's `/lib/apk/db/installed` records each package's name, version, origin, license and build commit. Use these fields to find the corresponding [Alpine 3.24 build recipes](https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable) and [source archives](https://distfiles.alpinelinux.org/distfiles/).

This repository includes the [GPL v2](licenses/LICENSE) and [Apache 2.0](licenses/LICENSE-APACHE-2.0) license texts.
