# How PodKit runs Linux programs

PodKit executes Linux AArch64 user-space programs inside a Go process. Each
PodKit VM has its own process table, filesystem and network stack. The runtime
implements the Linux interfaces that guest programs call, so it can start an
executable directly without booting a Linux kernel.

The guest architecture is always `linux/arm64`, including on amd64 hosts.
See [Build and test](build.md) for host platforms and test coverage.

## From an image to a running process

1. The [OCI package](../oci) selects the platform image and merges its layers
   into a root filesystem archive. The [virtual filesystem](../internal/vfs)
   also accepts a standalone tar or tar.gz archive.
2. The [ELF loader](../internal/elf) maps a static or dynamically linked
   executable into a [guest address space](../internal/memory). It supports
   position-independent executables and resolves both the ELF dynamic linker
   and `#!` script interpreters inside the guest filesystem.
3. The [JIT compiler](../internal/jit) translates short sequences of AArch64
   instructions into native amd64 or arm64 code. The [interpreter](../internal/arm64)
   handles instructions the JIT skips. Both use the same registers and memory.
4. The [Linux ABI implementation](../internal/linux) handles system calls,
   signals, file descriptors and scheduling. A task that blocks on I/O yields
   to other runnable tasks.

### CPU, memory and code reuse

The scheduler runs one guest thread at a time in instruction batches. Threads
can share memory and synchronize. Increasing `--cpus` changes the CPU count
reported to programs, but CPU-bound threads in one VM still run serially.
`--memory` sets a page budget for each guest address space. The host process
also uses memory for the filesystem, generated code and Go runtime.

Processes in a VM share compiled code. PodKit checks the guest page address
and contents before reusing a translation. Changes to data mappings refresh
address translations without recompiling code. Closing the VM frees its
native code.

On amd64, the SDK's `Config.JITCacheDir` saves guest code pages and branch
hints. A later VM can recompile them while loading the filesystem and verify
each page before use. Generated host code stays in memory.

## Files and snapshots

The guest writes to a copy-on-write layer over the base filesystem. A
persistent layer records the identity of its base, so reopening it requires
the same root filesystem. A writer lock prevents two VMs from updating the
same layer concurrently.

| Storage | What persists |
| --- | --- |
| File-backed layer | One `.ugfs` file stores filesystem metadata and changed pages. |
| Directory-backed layer | `root.ugfs` references content-addressed `.extent` files. PodKit writes changed extents before replacing the metadata. Named containers use this format. |
| [VM snapshot](../internal/linux/snapshot.go) | At an instruction boundary, PodKit captures the filesystem, tasks, address spaces, shared pages, file descriptors and pending waits. Restore works without a JIT cache. |

Close guest sockets and open peripheral handles, and let host callbacks
finish before taking a snapshot. If capture fails, the VM can keep running.
On restore, supply the original mounts, devices, extra disks and callbacks.
Extra disks must implement [`disk.SnapshotDevice`](../storage/disk/snapshot.go)
and match the saved generation. If you reconnect a persistent writable layer,
its generation must also match.

## Networking and devices

Each VM has a [gVisor network stack](../network/guest.go) with its own loopback
interface. On a [local network](../network/local), DNS resolves names and
aliases against active leases. PodKit carries IPv4 packets between container
processes over host loopback UDP. A published port forwards TCP or UDP from
the host to the guest's loopback interface.

The [Go SDK](sdk.md) accepts [serial](../device/serial), [USB](../device/usb),
[Bluetooth](../device/bluetooth) and [audio and camera](../device/media)
devices through `Config.Devices`. After a successful open, the VM owns and
closes these devices. Extra block devices in `Config.Disks` appear as
`/dev/vda`, `/dev/vdb` and so on. The caller closes them.

Audio playback and capture use AudioQueue on macOS, ALSA on Linux and WinMM
on Windows. The optional [video decoding service](../device/video) accepts
a listener from `vm.ListenVsock`.

## Diagnosing compatibility issues

PodKit implements a subset of Linux system calls, device requests and AArch64
instructions. Programs that create Linux namespaces can fail at startup.

- Use `--trace` to inspect guest system calls. Unimplemented calls usually
  return `ENOSYS` (`-38`).
- For an illegal instruction or memory fault, check the guest program counter
  and opcode in the error. Repeat the command with `--interpreter` to run
  without the JIT.
- Use `--stats` for execution counters. See the [CLI guide](cli.md) and
  [benchmarks](../tools/perf/README.md) for more detail.
