# AArch64 execution benchmarks

PodKit has two benchmark suites. The [Go benchmark](#jit-vs-interpreter) compares the JIT and interpreter in the same build. The [shell benchmark](#shell-benchmark) compares the Go JIT with the WebAssembly runtime from commit `12e265b`. The suites use different inputs and timing boundaries.

The recorded runs used an Apple M5 Pro, Go 1.27.5 with cgo disabled, and an Alpine 3.24.4 aarch64 guest with one CPU and 256 MiB of memory. All amd64 results include Rosetta translation overhead. Use an x86-64 host to measure native amd64 performance.

## JIT vs. interpreter

Run this command from the repository root. The tool sends progress to stderr and writes the JSON report to stdout.

```sh
CGO_ENABLED=0 go run ./tools/perf -pairs 16 > perf.json
```

The [benchmark](main.go) starts two workers from the same executable. Each worker loads the [Alpine test fixture](../../docs/build.md#test-fixture) once and runs all rounds in one guest. The report includes SHA-256 digests of the archive, BusyBox executable and input data. On macOS, `Rosetta` indicates whether the process ran under translation.

### Workloads

| Workload | Measurement and check |
| --- | --- |
| Sort | Shuffle the integers 00001 through 30000 using a fixed seed. Send one five-digit number per line to `busybox sort -r`. The entire output must match the descending sequence generated on the host. |
| Gzip round trip | Add the times for `busybox gzip -c` and `busybox gzip -dc`. Verify the gzip header and compare decompressed bytes with the input. |
| Short process | Run `busybox true` to measure the full lifetime of a short process. |
| Package query | Check that `apk info -e busybox` prints `busybox`. |

Timing starts immediately before spawning the guest process and includes standard I/O, on-demand compilation and waiting for exit. Each process must exit normally with status zero. The host validates the output after stopping the timer.

### Reading the report

The two workers take turns going first. The report separates the warm-up pair from the measured rounds. Speedup is the median interpreter time divided by the median JIT time. To estimate a 95% confidence interval, the tool resamples whole pairs with replacement 10,000 times and takes the 250th and 9,750th sorted estimates.

For runs with at least 16 measured pairs, the tool exits with a nonzero status after writing the report if sort or gzip has a speedup below 1.5× or a lower confidence bound at or below 1×.

| Field | Meaning |
| --- | --- |
| `ColdMS` | Time to load the filesystem and initialize the Linux compatibility layer, in milliseconds. |
| `FirstProcess.CompileMS` | Time spent successfully compiling blocks for the first short process. |
| `MS`, `CompileMS` | Elapsed time for a workload and the portion spent successfully compiling blocks, in milliseconds. |
| `Native`, `Interpreted` | Guest instructions run natively and by the interpreter. In JIT mode the second count tracks fallbacks. |
| `Blocks`, `Compiled` | Executions of nonempty native blocks and the number of newly compiled blocks. |
| `PeakRSSBytes` | Peak resident memory from worker startup through the end of the round, including runtime and guest data. |

### Recorded results on macOS

The arm64 and amd64 benchmarks ran concurrently on the same machine, before changes to `vfork` scheduling and anonymous page reclamation. The following times are medians of 16 measured pairs. Each worker reused the code compiled during warm-up.

| Host process | Workload | Interpreter (ms) | JIT (ms) | Speedup | 95% CI |
| --- | --- | ---: | ---: | ---: | ---: |
| [arm64](darwin-arm64.json) | Sort | 3261.34 | 62.42 | 52.25× | 52.10–52.44 |
| arm64 | Gzip round trip | 737.97 | 29.00 | 25.45× | 25.18–25.67 |
| arm64 | Short process | 1.48 | 0.13 | 11.07× | 8.42–15.33 |
| arm64 | Package query | 127.64 | 4.80 | 26.57× | 26.18–27.26 |
| [amd64 / Rosetta](darwin-amd64.json) | Sort | 4089.00 | 99.01 | 41.30× | 40.41–42.28 |
| amd64 / Rosetta | Gzip round trip | 933.22 | 37.30 | 25.02× | 24.95–25.45 |
| amd64 / Rosetta | Short process | 1.94 | 0.30 | 6.39× | 4.28–13.88 |
| amd64 / Rosetta | Package query | 165.91 | 7.17 | 23.14× | 21.64–26.74 |

The raw reports also record startup costs, warm-up compilation and peak memory.

| Host process | Interpreter cold start (ms) | JIT cold start (ms) | First process compilation (ms) | Interpreter peak RSS (MiB) | JIT peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| arm64 | 21.00 | 29.64 | 0.55 | 44.25 | 52.14 |
| amd64 / Rosetta | 34.29 | 37.58 | 0.85 | 44.38 | 54.89 |

## Shell benchmark

The baseline is the WebAssembly runtime at `12e265b`. Both workers ran as host processes of the same architecture in each pair. These historical measurements used an embedded Alpine archive on arm64. The amd64 run and today's [Go worker](shell/main.go) read the external archive and verify its SHA-256 digest.

| Metric | arm64, baseline → JIT (ms) | Speedup (95% CI) | amd64 / Rosetta, baseline → JIT (ms) | Speedup (95% CI) |
| --- | ---: | ---: | ---: | ---: |
| Cold start | 272.05 → 17.31 | 15.72× (14.97–16.36) | 689.03 → 87.66 | 7.86× (7.63–8.03) |
| Warm start | 88.33 → 17.40 | 5.08× (4.97–5.15) | 433.02 → 83.82 | 5.17× (5.07–5.32) |
| 128 short processes | 46.89 → 7.04 | 6.66× (6.52–6.79) | 85.09 → 13.21 | 6.44× (6.31–6.66) |
| Numeric sort | 613.24 → 124.72 | 4.92× (4.83–4.95) | 1053.82 → 243.96 | 4.32× (4.24–4.45) |
| Gzip round trip | 110.77 → 22.26 | 4.98× (4.93–5.04) | 217.66 → 37.20 | 5.85× (5.76–6.19) |
| APK query | 30.38 → 6.64 | 4.58× (4.53–4.61) | 67.75 → 9.06 | 7.48× (7.14–7.94) |
| Four commands combined | 801.66 → 160.89 | 4.98× (4.93–5.06) | 1431.12 → 303.92 | 4.71× (4.63–4.87) |

Speedup divides the baseline median by the JIT median over 16 pairs. For the combined row, sum the four command times in each round before taking the median. The intervals use 10,000 paired bootstrap samples. The geometric mean speedup over the four commands was [5.23× on arm64 (5.19–5.27)](shell-darwin-arm64.json) and [5.91× on amd64 under Rosetta (5.81–6.10)](shell-darwin-amd64.json).

All six medians exceeded the historical 4× target. All 96 individual comparisons on each architecture also met it. The lowest amd64 speedup was 4.11×. The reports include every measured round.

### Timing and cache behavior

The baseline commit's `compare.mjs` and `statistics.mjs` drive the comparison. After one warm-up pair, the runner alternates which runtime goes first. Each invocation starts a fresh host process. Cold starts use an empty directory per run. Warm starts reuse a separate `BENCH_CACHE` directory for each runtime. The baseline loads its kernel and EROFS image. The amd64 Go worker sets `Config.JITCacheDir` to the cache directory.

Startup runs from process creation until the worker reads and verifies `/etc/alpine-release` and prints `READY`. This includes archive loading, profile loading, code generation and Rosetta warm-up. The four commands then run in the same warm VM in the order listed in `jobs`. Timings include shell creation, on-demand compilation, pipes, standard I/O and exit. See `checks` in the reports for the SHA-256 digests of BusyBox, apk, the full sort result and the decompressed output.

### Effect of amd64 optimizations

This comparison used an earlier version of the Go JIT as the baseline. Each group used the same external archive, checksum verification and comparison scripts. The profiled run measured 16 pairs. In the first 16 unprofiled pairs the APK query differed by just 0.09 ms, so another 48 pairs were added. The table includes all 64 unprofiled pairs. Baseline times differ slightly because the groups were paired independently.

| Metric | Profile on, before → after (ms) | Reduction | Profile off, before → after (ms) | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Cold start | 88.50 → 87.45 | 1.18% | 89.25 → 86.56 | 3.01% |
| Warm start | 89.70 → 81.76 | 8.86% | 89.89 → 87.25 | 2.94% |
| 128 short processes | 20.43 → 13.10 | 35.87% | 20.45 → 19.71 | 3.58% |
| Numeric sort | 295.84 → 241.95 | 18.22% | 294.80 → 277.10 | 6.00% |
| Gzip round trip | 45.80 → 36.58 | 20.14% | 45.74 → 43.69 | 4.47% |
| APK query | 20.36 → 9.07 | 55.44% | 20.47 → 19.99 | 2.31% |

The SDK enables profiling across VMs when you set `Config.JITCacheDir`. Reuse the directory across starts to match the profiled run. Without the profile, numeric sort and the APK query missed the 4× WebAssembly comparison target. See [`jitComparison`](shell-darwin-amd64.json) for raw samples.

### Code reuse and execution

The JIT reuses native blocks within a VM by guest page address, complete code page contents and entry offset. It reclaims a thread's dispatch table when the thread exits. Matching layouts use a layout identifier and cache generation for validation. A layout change causes the JIT to recheck linked code pages. Data address caches invalidate independently. Short-lived processes share read-only ELF images and copy private pages on write. Snapshot restores skip cross-VM profiles.

The dynamic linker and `mmap` regions each start 128 pages away from their original bases to reduce address translation slot collisions. The loader preserves larger segment alignment requirements. Both backends inline same-page branches and eliminate operations on known zeros in long integer multiply-add sequences after checking the operands.

- **arm64.** A bitmap tracks verified code pages for each address space. Direct links across pages check the target page and scheduling budget. With time left in the slice, native execution continues across verified blocks, reducing saves and restores of general-purpose registers, vectors and flags.
- **amd64.** A profile stores guest code pages, visit counts, compilation tiers and indirect branch targets in `amd64.profile`. The measured warm profile occupied about 729 KiB. It contains neither host machine code nor command results. On startup the JIT recompiles entries in parallel with filesystem loading. A missing or corrupt profile gives a cold start. Rosetta translates individual blocks using separate CPU state, an empty address space and a zero execution budget. Before execution, the JIT verifies executable pages byte for byte. Cross-page links check the target and scheduling budget. A failed return prediction dispatches to the full actual address.
- **amd64 register and memory handling.** Guest X0, X1 and X2 stay live across blocks. The backend favors inlining frequent branches and represents the N and Z flags using a signed result. It stores carry, overflow and explicit N separately, allowing conditional branches to reuse valid host flags. For newly compiled hot blocks in long-running threads, read and write accesses cache their last page separately. Remapping and copy-on-write invalidate those entries.
- **macOS archive loading.** The system decompressor reads an in-memory single-member gzip archive in chunks while digest computation runs in parallel. On amd64 the digest queue holds up to 32 chunks, so tar parsing can overlap with the remaining checks. On arm64 a stored block spanning the full sliding window allows parallel decompression of two sections. Failure of a length, overlap or CRC check triggers a fallback to Go's standard library. Guest BusyBox executes all timed sort, compression and decompression commands.

| JIT | Median new blocks per suite | Median native instruction share | New blocks on second pass (processes, sort, gzip, APK) |
| --- | ---: | ---: | --- |
| arm64 | 4,425 | 99.991% | 0, 24, 33, 493 |
| amd64 / Rosetta | 2,566 | 99.952% | 168, 15, 22, 231 |

The medians come from warm starts and include the startup command. The amd64 block count includes entries recompiled at startup. Rosetta warm-up contributes no guest instructions or executed blocks. The last column comes from `separateProfile`, which runs the suite twice in one VM. On amd64, a prior run populated a separate profile directory. The new VM precompiled 2,444 blocks at startup and compiled another 92 on demand during the first pass.

The initial eager compilation budgets were 640 KiB on native hosts and 432 KiB under Rosetta. Once the budget ran out, rare entries stayed in the interpreter until they exceeded four visits on a native host or 144 under Rosetta. Cold branches can cross verified pages until code changes, an exception occurs or execution reaches a compiled entry. The second pass includes entries reaching their threshold for the first time. Each combination of guest page address, contents and entry point produces one reusable native block per cache generation.

### Reproducing the shell benchmark

Set `PODKIT_TEST_ROOTFS` to the original Alpine archive or run this test to populate the [fixture cache](../../docs/build.md#test-fixture).

```sh
CGO_ENABLED=0 go test -count=1 ./internal/vfs -run '^TestAlpine$'
```

For per-command warm timings and allocation counts, run the Go benchmark directly.

```sh
CGO_ENABLED=0 go test ./internal/linux -run '^$' -bench '^BenchmarkExec$' -benchmem
```

For the full paired comparison, run the following script from the repository root. It uses Git history, Python 3.11 or later and Node.js. The recorded run used Node.js 26.15.1. The script extracts the old source and its assets into a temporary directory. Set `GOARCH=amd64` for the amd64 run.

```sh
set -eu
export CGO_ENABLED=0 GOWORK=off GOARCH=arm64
work=$(mktemp -d)
git archive 12e265b | tar -x -C "$work"
(
  cd "$work"
  python3 - <<'PY'
from pathlib import Path
from tools.build import CORE_DOWNLOADS, UNKERNEL_URL, download
assets = Path("dist/assets")
assets.mkdir(parents=True, exist_ok=True)
for name, digest in CORE_DOWNLOADS.items():
    if Path(name).stem in ("unkernel", "alpine"):
        download(f"{UNKERNEL_URL}/{name}", assets / name, digest)
PY
  go build -mod=readonly -o baseline ./tools/perf
)
go build -mod=readonly -o "$work/current" ./tools/perf/shell
node "$work/tools/perf/compare.mjs" --baseline "$work/baseline" --worker "$work/current" --rounds 16 > "$work/pairs.json"
node - "$work/pairs.json" <<'JS'
const { rounds, medians } = require(process.argv[2])
if (rounds !== 16) throw Error("expected 16 pairs")
for (const key of ["cold.boot", "warm.boot", "warm.fork", "warm.sort", "warm.gzip", "warm.apk"]) {
  const { ratio } = medians[key]
  console.log(key, (1 / ratio).toFixed(3) + "×")
  if (!(ratio > 0 && ratio <= 1 / 4)) process.exitCode = 1
}
JS
```

The historical script calls the Go worker `go` and the WebAssembly worker `baseline`. Its `medians.*.ratio` divides the Go time by the baseline time. The tables and the reports' `speedup` fields use the reciprocal. Kernel and EROFS hashes in the script refer to the baseline. The checked-in reports include a separate Alpine archive digest for the Go worker.
