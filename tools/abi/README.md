# Linux 7.3 user-space ABI comparison

Run from the repository root. The runner builds one static, cgo-free Linux probe per architecture, installs it in an empty in-memory filesystem, and executes it with two guest CPUs. No container image is required.

## Collect guest observations

```sh
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/guest
CGO_ENABLED=0 go run ./tools/abi -out /tmp/podkit-abi/interpreter -interpreter
```

Each directory contains `probe-arm64`, `arm64.json`, `probe-amd64` and `amd64.json`. Use `-arch arm64` or `-arch amd64` for a single platform. `-timeout 2m` sets a two-minute build and execution deadline per platform. Use fresh directories for each run. The source label identifies the requested engine mode. JIT mode allows interpreter fallback.

Collection succeeds when the probes run and their reports validate. It prints the observed `uname` release and whether it belongs to the requested 7.3 series. Collection alone does not verify compatibility.

## Collect Linux references

Copy each probe unchanged to a native Linux 7.3 machine with the matching CPU architecture. Run it by path with no arguments. It needs a readable copy of its executable and a writable temporary directory. Use a normal procfs mount and record the reference machine's kernel, identity, CPU affinity and filesystem configuration with the results.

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

Comparison reads the existing reports without rebuilding or executing anything. It rejects missing or invalid reports, a guest used as a native reference, and platform or SHA-256 mismatches. For each valid pair it writes `<arch>.diff.json` under `-out`. It tries both platforms even if the first fails.

Each row compares a value and numeric Linux `errno`. A successful call has `errno` zero. A failed prerequisite can prevent dependent observations. The sorted union of keys distinguishes `missing_guest` and `missing_native` from `different` and `equal`. The report preserves release strings and errno differences even when either release is outside the target series.

The command exits nonzero if any row differs or either `uname` release falls outside Linux 7.3, including release candidates. The summary counts `context.*` differences separately. These include IDs, group membership, capability and seccomp fields, CPU affinity size, page size and kernel build string. Account for machine configuration when interpreting those rows. They still affect the exit status.

## Scope

The probe checks `uname`, procfs, credentials and namespace links, file metadata and lifetime after unlink, `openat2`, `statx`, `cachestat`, thread identity, futex mismatch, pidfds, targeted signal delivery, memory protections, anonymous page discard, file seals, `epoll` one-shot rearming and invalid syscall arguments. It compares relationships and observable effects instead of process IDs, addresses and allocated descriptor numbers.

The following checks also run in the same ELF on the guest and the native reference.

| Group | Observations |
| --- | --- |
| `splice.*` | Transfer a five-byte payload through two nonblocking pipes with `vmsplice`, `tee` and `splice`. Verify both copies and the drained input. |
| `bpf.*` | Create private HASH and ARRAY maps, inspect metadata and initial state, update and enumerate a key, test deletion, freeze and attempt another update. No program is loaded or attached. |
| `uffd.*` | Negotiate user-mode-only `userfaultfd`, register anonymous pages, copy and zero pages, wake and unregister. The probe populates pages before reading them, so it needs no blocking fault handler. |
| `secret.*` | Check `memfd_secret` size, descriptor access, mapping modes and kernel copy behavior. The probe avoids directly touching pages that could fault under a low memory-lock limit. |
| `seccomp.*`, `landlock.*`, `lsm.*`, `fanotify.*` | Query actions, notification sizes and security modules. Add a rule to a temporary, unapplied ruleset and check rejected arguments. The probe installs no filters or restrictions and attaches no fanotify marks. |
| `x86.*` | Read the default LDT on amd64. |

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
| `native_verification` | `pending` for all rows. This scan makes no behavioral claims. |

The scan follows the outer `syscall` and `socketcall` cases, socket creation, `x86Numbers`, the common amd64 range, and the explicit `translateX86` and `legacyX86` branches. A translation alone does not count as a handler. `-strict` returns a nonzero exit status after writing the CSV if any non-stub entry lacks a route. Review the scanner if the dispatch structure changes. A matching branch may still reject arguments or return an error. The probe observations above test selected behaviors and cannot certify entire syscall numbers.

### Verify or regenerate

Use an unmodified Linux v7.3 checkout. The generator checks the SHA-256 hashes of both input tables before applying the ABI filters. The normal offline audit also checks the generated CSV digest.

```sh
go run ./tools/abi/coverage -linux /path/to/linux-v7.3
go run ./tools/abi/coverage -linux /path/to/linux-v7.3 -generate /tmp/linux-7.3.csv
cmp tools/abi/coverage/linux-7.3.csv /tmp/linux-7.3.csv
```

The arm64 [table link](https://github.com/torvalds/linux/blob/v7.3/arch/arm64/tools/syscall_64.tbl) points to the [generic table](https://github.com/torvalds/linux/blob/v7.3/scripts/syscall.tbl). The [generic build rules](https://github.com/torvalds/linux/blob/v7.3/scripts/Makefile.asm-headers) select `common` and `64`. The [arm64 rules](https://github.com/torvalds/linux/blob/v7.3/arch/arm64/kernel/Makefile.syscalls) add `renameat`, `rlimit` and `memfd_secret`. The [amd64 table](https://github.com/torvalds/linux/blob/v7.3/arch/x86/entry/syscalls/syscall_64.tbl) uses `common` and `64`.
