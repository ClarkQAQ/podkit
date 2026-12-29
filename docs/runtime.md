# How PodKit runs Linux programs

PodKit executes Linux AArch64 and x86-64 user-space programs inside a Go process. Each
PodKit VM has its own process table, filesystem and network stack. The runtime
implements the Linux interfaces that guest programs call, so it can start an
executable directly without booting a Linux kernel.

Each VM runs one platform, `linux/arm64` or `linux/amd64`. Both can run
concurrently in the same process. A bare root filesystem defaults to the
host architecture unless you select a platform. Images with platform
metadata and VM snapshots reject a conflicting selection.
The loader checks the ELF machine of the executable and its dynamic linker.
See [Build and test](build.md) for host platforms and test coverage.

## From an image to a running process

1. The [OCI package](../oci) selects the platform image and merges its layers
   into a root filesystem archive. The [virtual filesystem](../internal/vfs)
   also accepts a standalone tar or tar.gz archive.
2. The [ELF loader](../internal/elf) maps a static or dynamically linked
   executable into a [guest address space](../internal/memory). It supports
   position-independent executables and resolves both the ELF dynamic linker
   and `#!` script interpreters inside the guest filesystem.
3. The [AArch64 JIT](../internal/jit) and [x86-64 JIT](../internal/jitx86)
   compile guest instructions to native code on both arm64 and amd64 hosts.
   The [AArch64](../internal/arm64) and [x86-64](../internal/x86) interpreters
   share the corresponding JIT's register state and execute fallback paths.
4. The [Linux ABI implementation](../internal/linux) handles system calls,
   signals, file descriptors and scheduling. A task that blocks on I/O yields
   to other runnable tasks.

### CPU, memory and code reuse

New VMs default to Go's available parallelism (`GOMAXPROCS`). Set
`--cpus N` or `Config.CPUs` to select the guest CPU count. A single
runnable task stays on the scheduler thread. When multiple guest tasks
are ready, up to `min(CPUs, GOMAXPROCS)` execution slots can run
instructions concurrently against a stable page table.
The scheduler joins the slots before system calls, atomic read-modify-write
operations, page-table changes, signal delivery and snapshot capture.
CPU affinity restricts which slots can run a task.
`--memory` sets a page budget for each guest address space. Private anonymous
`MAP_NORESERVE` mappings count against the budget as pages are accessed.
The host process also uses memory for the filesystem, generated code and Go
runtime. Without a writable layer limit, `statfs` reports a virtual 64 GiB
root volume and deducts allocated file blocks. This value reserves no host storage.

Processes reuse translations by guest page address, contents and entry
point. Each execution slot keeps its own memory translations. For amd64
guests, slots can also share immutable native blocks when the host supports
separate writable and executable views of the code arena. Otherwise the
cache stays local to each slot. For arm64 guests, each slot owns a code
arena. Closing the VM frees the native code.

The x86-64 translator counts visits by entry offset and reuses the decoder
and compiler buffers. It uses observed branch destinations to extend a
translation within a single code page. Generated blocks check the page
identity, memory access rights and remaining instruction budget. On arm64
hosts, the x86-64 translator keeps comparison flags in the host condition
code layout and computes parity when a branch or exit consumes it. In
serial execution, adjacent register pushes or pops can share one address
check. A group that spans pages retries from its first instruction.

The SDK's `Config.JITCacheDir` saves guest code pages and execution feedback
for single-CPU amd64 guests on either host architecture and for arm64 guests
on amd64 hosts. A later VM can recompile blocks while loading the root
filesystem and checks each page against guest memory before use. Generated
host code stays in memory. For arm64 guests under Rosetta the engine limits
eager compilation and restores partial visit counts for cold entries.

On macOS under Rosetta, the gzip archive loader computes the filesystem
digest through the system SHA-256 API during decompression. If the API
fails, Go recomputes the digest from the full uncompressed archive.

### Resident memory

The optional SDK resident budget uses whole 4 KiB pages across all guest processes. Shared mappings, shared memory segments and forked pages count once per distinct backing page. Copy-on-write allocates a new charge when another guest reference retains the old page. Memory-backed files, including open unlinked files, count even without a mapping. A file-backed guest mapping counts while resident. Disk contents outside guest mappings, emulator state, JIT code, image caches and host filesystem buffers consume separate host resources.

A rejected allocation can return `ENOMEM` or an SDK error matching `podkit.ErrMemoryLimit`. An instruction fault that cannot obtain a page ends the faulting process with signal 9. Other processes can continue. Reapply `ResidentMemoryBytes` when restoring a snapshot. Restore checks the resident set before allowing guest execution.

## Files and snapshots

The guest writes to a copy-on-write layer over the base filesystem. A
persistent layer records the platform and base identity. Reopening it requires
the same architecture and root filesystem. A writer lock prevents two VMs
from updating the same layer concurrently. PodKit rejects older layer,
container binding and snapshot formats.

| Storage | What persists |
| --- | --- |
| File-backed layer | One `.ugfs` file stores filesystem metadata and changed pages. |
| Directory-backed layer | `root.ugfs` references content-addressed `.extent` files. PodKit writes changed extents before replacing the metadata. Named containers use this format. |
| [VM snapshot](../internal/linux/snapshot.go) | At an instruction boundary, PodKit captures the filesystem, tasks, address spaces, shared pages, file descriptors and pending waits. Restore works without a JIT cache. |

Close guest sockets and open peripheral handles, and let host callbacks
finish before taking a snapshot. Release secret memory and userfaultfd
descriptors and mappings first. The snapshot retains seccomp filters,
listener notifications, guest BPF maps and Landlock rules. If capture fails, the VM can keep running.
Restoring a snapshot reuses its platform, CPU count and memory budget.
Supply the original mounts, devices, extra disks and callbacks.
Extra disks must implement [`disk.SnapshotDevice`](../storage/disk/snapshot.go)
and match the saved generation. If you reconnect a persistent writable layer,
its generation must also match.

### Directory disk reads

A stopped file view loads the base image and the disk metadata, then reads verified extents on demand. It keeps one 8 MiB logical extent hot across all open handles. Directory listing does not read file extents. A lookup within a sparse file may inspect other extents of that same file to locate a hole.

A VM opened with a resident limit also defers fully allocated directory-disk files until first use. Startup checks the length of each extent and reserves quota for every page. The first read verifies its checksum. Writes and shared mappings retain the affected extents. Sync reuses the other digests. Damaged data can therefore report an error at first access. An explicit full replacement or truncation to zero can discard the old contents without reading them.

Sparse writable files still load their page index and data at VM startup. Extending or partially truncating an existing file, punching a hole, retaining a deleted file across sync and capturing a self-contained snapshot may load all remaining pages of that file. Budget separately for these host allocations. See the [directory disk measurements](../tools/perf/disk/README.md).

### Storage accounting

Set independent limits through the [Go SDK](sdk.md#set-storage-limits),
[CLI](cli.md#limit-storage) or [Compose](build-compose.md#storage-limits).

- The writable layer charges each allocated 4 KiB page once. Changing a byte of an image file allocates a page. Subsequent writes to that page reuse it. Original image data, sparse holes, separate mounts and tmpfs do not consume this budget. Preallocated ranges and shared file mappings can reserve pages. The limit persists with the disk and snapshots.
- Host directories and named volumes count the logical sizes of regular files, including existing files and data copied into a new volume. Hard links to the same file count once within a mount. Each bind mount has its own limit. A named volume shares its limit and usage across processes.
- PodKit accounts for its own writes immediately. It checks for external changes on the next quota operation after a one-second interval. A direct host write can temporarily push usage over the limit. Host writes remain under the host filesystem's control.

An over-limit mount stays accessible. Reads, deletion, truncation and overwrites that do not increase usage remain available on writable mounts. Once enough space is free, writes can grow files again. A new volume whose initial copy would exceed the limit fails initialization. Increase its limit or request an empty volume with `NoCopy`.

These limits measure file data. Host metadata, deduplication and temporary storage can make physical disk usage differ.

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

PodKit targets the Linux 7.3.0 user-space ABI on arm64 and amd64.
`uname -r`, `/proc/version` and `/proc/sys/kernel/osrelease` report the
guest release `7.3.0`. This identifies the compatibility layer. Use the
[syscall audit](../tools/abi/README.md#audit-the-syscall-inventory) to check
which syscall numbers have handlers. The [per-syscall comparison](../tools/abi/README.md#compare-paths-for-each-syscall)
shows which normal, error and boundary cases have matching Linux observations.

- Root commands in CLI image containers receive `CAP_SETUID` and `CAP_SETGID`
  so package managers can switch to a service account. They start with
  `no_new_privs` set so download helpers can apply Landlock rules before
  switching users. Other users, raw rootfs runs and SDK commands start with
  empty capability sets by default.
  Guest mounts require `CAP_SYS_ADMIN`. Changing the process root to a directory
  requires `CAP_SYS_CHROOT`. See [CLI capability flags](cli.md) or
  [SDK commands](sdk.md). These settings affect the guest only.
- The loader publishes the ELF auxiliary vector through the initial stack,
  `/proc/self/auxv` and `PR_GET_AUXV`. It accepts the original 32-byte
  `rseq` registration and the extended ABI with 64-byte alignment. Time
  slice extensions are disabled, so `rseq_slice_yield` returns `ENOSYS`.
- Seccomp runs classic BPF filters against the guest's original syscall
  number and arguments. BPF maps are guest objects. Loading eBPF programs
  and attaching them to a host kernel are unsupported.
- Landlock implements guest filesystem, network and process restrictions.
  The guest reports capability, Landlock and the AppArmor label interface.
  It exposes the `unconfined` label through procfs and the LSM attribute
  calls. Loading AppArmor profiles and streaming audit events are unsupported.
- A parent can use `PTRACE_O_TRACEEXIT` to inspect the pending exit status
  before memory teardown. `process_mrelease` can reclaim private pages at
  that stop if no live process still uses the address space.
- Anonymous memory supports `MADV_DONTFORK`, `MADV_WIPEONFORK` and their
  inverses. Guard pages retain their protection through `mprotect`, fork
  and snapshots. Removing a guard restores the current mapping permissions.
- The in-memory filesystem supports atomic `RENAME_EXCHANGE` and
  `RENAME_WHITEOUT`. Host directory mounts return `EOPNOTSUPP` for these
  operations. Unprivileged fanotify groups report file identifiers.
  Guest tmpfs mounts support user and group quotas, including block and
  inode limits, grace periods and quota queries via `quotactl_fd`.
- Userfaultfd supports missing pages and write protection in private
  anonymous mappings. Shared registrations and minor faults are unsupported.
  Secret memory is isolated within the guest memory model.
- The guest CPUs do not expose hardware shadow stacks. x86-64 supports
  protection keys, execute-only mappings and standard XSAVE state for
  x87, SSE and PKRU, including signal frames. AVX is unavailable. Some
  x87 transcendental operations use binary64 approximations. The timestamp
  counter is simulated.
- Machine control calls validate guest permissions and arguments. The
  runtime cannot load Linux kernel modules, boot a kernel image or activate
  a swap device.

- Use `--trace` to inspect guest system calls. Unimplemented calls usually
  return `ENOSYS` (`-38`).
- For an illegal instruction or memory fault, check the guest program counter
  and opcode in the error. Repeat the command with `--interpreter` to run
  without the JIT.
- Use `--stats` for execution counters. See the [CLI guide](cli.md) and
  [benchmarks](../tools/perf/README.md) for more detail.
