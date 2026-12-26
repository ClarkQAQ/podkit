# Build and test checks

Run the check tool from the repository root.

```sh
CGO_ENABLED=0 GOWORK=off go run ./tools/check
```

The tool sets `CGO_ENABLED=0` and `GOWORK=off` for each Go subprocess. The first run may download Go modules and the [Alpine test fixture](../../docs/build.md#test-fixture).

1. **SDK examples.** Build each of the [six examples](../../examples/README.md) in a temporary Go module with a local replacement for PodKit. Verify that the binaries exclude the fixture archive and that the examples have no dependency on the internal fixture loader. Run them against a temporary image cache to test OCI commands, archives, snapshots, HTTP port forwarding and network aliases. Run the persistence example twice and check that its counter advances from 1 to 2.
2. **Cross-compilation.** Build all packages for macOS, Linux and Windows on arm64 and amd64. Execute binaries only for the current host.
3. **Offline CLI.** Launch each command in an empty directory with guest networking disabled. Boot from a root filesystem archive, an SDK-exported image, an imported tag and a snapshot. Check the guest release and architecture, standard streams, nonzero exit status and the interpreter's default shell.
4. **Module tests.** Run `go test -mod=readonly -count=1 ./...` on the host with test result caching disabled.

The tool removes its temporary modules and build outputs on exit and returns a nonzero status if any check fails.
