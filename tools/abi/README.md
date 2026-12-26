# Linux 7.3.0 user-space ABI comparison

Run from the repository root. The runner builds one static, cgo-free Linux probe per architecture, installs it in an empty in-memory filesystem, and executes it with two guest CPUs. No container image is required.

## Collect guest observations

```sh
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/guest
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/interpreter -interpreter
```

Each directory contains `probe-arm64`, `arm64.json`, `probe-amd64` and `amd64.json`. Use `-arch arm64` or `-arch amd64` for a single platform. `-timeout 2m` sets a two-minute build and execution deadline per platform. Use fresh directories for each run. The source label identifies the requested engine mode. JIT mode allows interpreter fallback.

Collection prints the observed `uname` release. The target check requires Linux 7.3.0, the requested machine type and consistent procfs identity. A distribution suffix such as `-070300-generic` is accepted for target identification. Release candidates and other patch levels fail. Collection alone does not verify compatibility.

## Collect Linux references

### Boot a reference kernel with QEMU

Supply a Linux 7.3.0 arm64 `Image` and amd64 `vmlinuz` as `$KERNELS/arm64/Image` and `$KERNELS/amd64/vmlinuz`. Put `qemu-system-aarch64` and `qemu-system-x86_64` on `PATH`. The kernels must support an uncompressed initramfs, serial console, procfs, sysfs, devtmpfs and tmpfs.

```sh
go run ./tools/abi -out /tmp/podkit-abi/guest \
  -compare /tmp/podkit-abi/native -kernel-dir "$KERNELS" -timeout 2m
```

The runner boots each kernel with two CPUs and no network devices. A temporary initramfs contains the exact ELF from `-out`. The probe runs with UID 0, an empty capability bounding set and a private tmpfs at `/tmp`. The runner retains the serial log and reference JSON in `-compare`, then performs the strict comparison. It uses HVF for arm64 on Apple Silicon and QEMU TCG elsewhere. TCG executes the target kernel with an emulated CPU. For a hardware-native comparison, run the ELF directly on matching hardware.

Match the BPF policy on both sides. A reference with `kernel.unprivileged_bpf_disabled=2` pairs with `-unprivileged-bpf-disabled 2` during guest collection. To exercise map operations with the guest's usual policy, use a fresh reference directory and pass `-append 'sysctl.kernel.unprivileged_bpf_disabled=0'` when booting the disposable reference kernels. Inspect `context.unprivileged_bpf_disabled` in both reports.

### Include privileged paths

Pass `-mount-profile` during guest collection and during the reference boot. The same probe also runs in a fresh PodKit guest and in a separate session and mount namespace under the reference kernel. Both runners verify the effective capabilities and merge the additional observations into the ordinary report.

```sh
d=/tmp/podkit-abi/privileged
go run ./tools/abi -mount-profile -out "$d/jit" -timeout 2m
go run ./tools/abi -mount-profile -interpreter -out "$d/interpreter" -timeout 3m
go run ./tools/abi -mount-profile -out "$d/jit" -compare "$d/linux" \
  -kernel-dir "$KERNELS" -append 'sysctl.kernel.unprivileged_bpf_disabled=0' -timeout 2m
go run ./tools/abi -out "$d/interpreter" -compare "$d/linux"
```

This profile exercises tmpfs mounts, quotas, `pivot_root`, credentials, accounting, clock changes, Ctrl-Alt-Delete settings and unloading empty kexec slots. Changes apply only inside the disposable kernels. The profile checks invalid module and swap requests. It never installs a module, loads a kernel image or activates swap. Running the ELF directly uses the ordinary profile.

### Run directly on Linux

Copy each probe unchanged to a native Linux 7.3.0 machine with the matching CPU architecture. Run it by path with no arguments. It needs a readable copy of its executable and a writable temporary directory. Use a normal procfs mount and record the reference machine's kernel, identity, CPU affinity and filesystem configuration with the results.

On arm64 Linux run

```sh
chmod +x probe-arm64
./probe-arm64 > arm64.json
```

On amd64 Linux run

```sh
chmod +x probe-amd64
./probe-amd64 > amd64.json
```

Copy the two JSON files back to `/tmp/podkit-abi/native/`. The probe hashes its own executable. Rebuilding it on the reference machine can change the hash. The source label and hash help detect mixed inputs but do not attest to the origin of a reference. Supply genuine Linux observations for each platform.

## Compare

```sh
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/guest -compare /tmp/podkit-abi/native
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/interpreter -compare /tmp/podkit-abi/native
```

Without `-kernel-dir`, comparison reads the existing reports without rebuilding or executing anything. It rejects missing or invalid reports, a guest used as a native reference, and platform or SHA-256 mismatches. For each valid pair it writes `<arch>.diff.json` under `-out`. It tries both platforms even if the first fails.

Each row compares a value and numeric Linux `errno`. A successful call has `errno` zero. A failed prerequisite can prevent dependent observations. The sorted union of keys distinguishes `missing_guest` and `missing_native` from `different` and `equal`. The report preserves release strings and errno differences even when either release is outside the target series.

The command exits nonzero if any row differs or either target check fails. `local_version_differences` counts the subset of raw differences caused by release suffixes when both target checks pass. The summary counts `context.*` differences separately. These include IDs, group membership, capability and seccomp fields, CPU affinity size, page size and kernel build string. Account for machine configuration when interpreting those rows. They still affect the exit status.

## Scope

The probe checks `uname`, procfs, credentials and namespace links, file metadata and lifetime after unlink, `openat2`, `statx`, `cachestat`, thread identity, futex mismatch, pidfds, targeted signal delivery, memory protections, anonymous page discard, file seals, `epoll` one-shot rearming and invalid syscall arguments. It compares relationships and observable effects instead of process IDs, addresses and allocated descriptor numbers.

The following checks also run in the same ELF on the guest and the native reference.

| Group | Observations |
| --- | --- |
| `sys.<name>.<kind>.*` | Exercise assigned syscall numbers on each architecture, including legacy amd64 entry points and upstream stubs. See the [per-number audit](#compare-paths-for-each-syscall). |
| `release.*`, `restart.*`, `signal.*` | Observe a ptrace exit stop before and after `process_mrelease`, restart an interrupted sleep and check signal delivery and mask restoration. |
| `mounts.*`, `credential.*` | Check mount contexts and namespace transitions, filesystem identity changes and restoration. |
| `elf.*`, `rseq.*`, `thread.*` | Compare ELF auxiliary vectors, legacy and extended rseq registration, futex timeouts, NUMA words, vector validation and robust unlocks. |
| `rename.*`, `mount.*`, `namespace.*`, `xattr.*` | Check file exchanges, whiteouts, mount and namespace enumeration, and descriptor-relative attribute operations. |
| `advice.*`, `mapping.*`, `io_uring.*` | Compare fork inheritance, guard pages, mapping moves, seals and protections, NUMA policy, ring creation, registration and chained queries. |
| `eventfd.*`, `timerfd.*`, `signalfd.*`, `pidfd.*`, `pipe.*`, `fcntl.*` | Verify descriptor flags, readiness, boundary values, sharing and errors. |
| `socket.*`, `socketpair.*` | Check local address binding, socket options, Unix socket data, credentials and close behavior. |
| `splice.*` | Transfer a five-byte payload through two nonblocking pipes with `vmsplice`, `tee` and `splice`. Verify both copies and the drained input. |
| `bpf.*` | Create private HASH and ARRAY maps, inspect metadata and initial state, update and enumerate a key, test deletion, freeze and attempt another update. No program is loaded or attached. |
| `uffd.*` | Negotiate user-mode-only `userfaultfd`, register anonymous pages, copy and zero pages, wake and unregister. The probe populates pages before reading them, so it needs no blocking fault handler. |
| `secret.*` | Check `memfd_secret` mapping modes, partial user copies, local and remote transfer semantics, and page pinning. |
| `seccomp.*`, `landlock.*`, `lsm.*`, `fanotify.*` | Query actions, notification sizes and active security modules. Apply Landlock whiteout rules to a disposable probe thread and mark only probe-owned files and directories for fanotify events. |
| `x86.*`, `pkey.*` and amd64 syscall cases | Check the default LDT, FS/GS access, CPUID, protection keys, execute-only mappings, XSAVE signal state and invalid probe trampolines. |

Use the same ordinary user and security profile for repeated reference runs. BPF policy, seccomp, enabled LSMs, filesystem support and kernel build options can change individual results. The `context.*` rows include Landlock ABI and errata, LSM module IDs, fanotify FID group availability and the response to invalid shadow-stack flags. Unsupported hardware can reject that call before checking flags. A denied creation remains in the output with its errno. Dependent observations may then be absent.

A matching pair covers only the recorded paths. It does not certify the entire Linux ABI. The repository includes no native reference data.

## Audit the syscall inventory

Run the offline audit from the repository root. It reads the current Go source under `internal/linux` and writes one row per assigned guest syscall number. This command is separate from probe collection and leaves the JSON reports unchanged.

```sh
go run ./tools/abi/coverage -out /tmp/podkit-syscalls.csv
go run ./tools/abi/coverage -strict -out /tmp/podkit-syscalls.csv
```

The [v7.3 inventory](coverage/linux-7.3.csv) is keyed by guest platform and number. Unassigned numbers and the separate x32 and 32-bit ABIs are excluded. Upstream stubs have no entry point or use `sys_ni_syscall`. The summary counts them separately from routed and missing entry points. Kernel build options may also affect the availability of an upstream entry.

| Column | Interpretation |
| --- | --- |
| `upstream` | `entry` or `stub` in the architecture's Linux table. |
| `dispatch` | `routed` means the static scan found a handler path. `missing` means it found none. |
| `route` | The common syscall or socket handler and its number, an amd64 legacy handler, or the unhandled translation target. Empty if amd64 has no translation or legacy handler. |
| `native_verification` | `pending` in an offline audit. Supply both report directories to evaluate observations. |

The scan follows the outer `syscall` and `socketcall` cases, socket creation, `x86Numbers`, the common amd64 range, and the explicit `translateX86` and `legacyX86` branches. A translation alone does not count as a handler. `-strict` returns a nonzero exit status after writing the CSV if any non-stub entry lacks a route. Review the scanner if the dispatch structure changes. A matching branch may still reject arguments or return an error. The probe observations above test selected behaviors and cannot certify entire syscall numbers.

### Compare paths for each syscall

Use the two-platform reports from the same profile. The guest directory must still contain both ELF files. The audit checks their hashes against the reports, validates both target kernels and rejects mixed guest engines.

```sh
go run ./tools/abi/coverage -strict -guest "$d/jit" -native "$d/linux" -out "$d/jit.csv"
go run ./tools/abi/coverage -strict -guest "$d/interpreter" -native "$d/linux" -out "$d/interpreter.csv"
go run ./tools/abi/coverage -require-complete -guest "$d/jit" -native "$d/linux"
```

Each `sys.<name>.<kind>.<case>` observation carries a value or a numeric errno. The kinds are `ok`, `error` and `edge`. A `.via.` label references a checked observation elsewhere in the same report. It adds no independent execution. The CSV counts matching `normal`, `error` and `boundary` observations. `missing_paths` lists any categories without matching evidence. `other` includes unavailable success paths such as a denied map creation. `differences` counts unequal or missing observations and unexpected stub results.

The audit checks outcomes as well as labels. For example, `brk` and filesystem ID changes can fail without setting errno. The probe checks the unchanged state. A verified signal interruption completes `pause` and `rt_sigsuspend`, and an accepted asynchronous `io_cancel` returns `EINPROGRESS`. Invalid signal frames and direct calls to `uretprobe` are tested in children so their terminating signals can be compared.

| State | Evidence |
| --- | --- |
| `pending` | No syscall observation. |
| `partial` | Some observations match, with at least one path still missing. |
| `matched` | At least one matching case in each of the three categories. |
| `stub_verified` | Both zero and boundary argument probes return `ENOSYS` on each side. |
| `divergent` | An observation differs, is missing on one side or contradicts the upstream stub contract. |

Differential coverage fails on divergence. `-strict` also fails on missing routes and unobserved numbers. `-require-complete` additionally fails on partial entries, including calls with no ordinary error return such as `getpid`. Neither flag suppresses differences in the separate full-report comparison. Check its raw rows for release strings, kernel configuration and other effects outside the per-syscall labels. Matching all three categories only covers the cases exercised.

### Verify or regenerate

Use an unmodified Linux v7.3 checkout. The generator checks the SHA-256 hashes of both input tables before applying the ABI filters. The normal offline audit also checks the generated CSV digest.

```sh
go run ./tools/abi/coverage -linux /path/to/linux-v7.3
go run ./tools/abi/coverage -linux /path/to/linux-v7.3 -generate /tmp/linux-7.3.csv
cmp tools/abi/coverage/linux-7.3.csv /tmp/linux-7.3.csv
```

The arm64 [table link](https://github.com/torvalds/linux/blob/v7.3/arch/arm64/tools/syscall_64.tbl) points to the [generic table](https://github.com/torvalds/linux/blob/v7.3/scripts/syscall.tbl). The [generic build rules](https://github.com/torvalds/linux/blob/v7.3/scripts/Makefile.asm-headers) select `common` and `64`. The [arm64 rules](https://github.com/torvalds/linux/blob/v7.3/arch/arm64/kernel/Makefile.syscalls) add `renameat`, `rlimit` and `memfd_secret`. The [amd64 table](https://github.com/torvalds/linux/blob/v7.3/arch/x86/entry/syscalls/syscall_64.tbl) uses `common` and `64`.
