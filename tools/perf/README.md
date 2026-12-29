# Linux guest execution benchmarks

The [JIT and interpreter benchmark](#jit-vs-interpreter) times individual guest processes. The [shell benchmark](#shell-benchmark) measures startup and four commands in fresh host processes. The [multicore benchmark](#multicore-benchmark) changes the CPU count while keeping total work fixed. The [directory disk benchmark](disk/README.md) measures stopped reads, cold starts and durable random writes. For syscall checks see the [ABI comparison guide](../abi/README.md).

## Benchmark both guest architectures

Run from the repository root. The process architecture selects the JIT backend. The guest selects the Linux instruction set, syscall ABI and Alpine fixture.

```sh
export CGO_ENABLED=0 GOWORK=off
for guest in arm64 amd64; do
  go run ./tools/perf -guest "$guest" -pairs 16 > "jit-$guest.json"
  go run ./tools/perf/paired -guest "$guest" -pairs 16 > "shell-$guest.json"
  for cpus in 1 2 4 8 auto; do
    go run ./tools/perf/multicore -guest "$guest" -cpus "$cpus" \
      -threads 18 -iterations 200000 -pairs 16 > "multi-$guest-$cpus.json"
  done
done
```

## Shell benchmark

The [paired runner](paired) embeds the [workloads and checks](paired/suite.json). They cover 128 short processes, numeric sorting, a gzip round trip and an APK query. The runner verifies the guest binaries and full sort and decompression outputs before timing. Use `-input path/to/suite.json` to supply custom jobs and checks.

Each worker uses a fresh directory for each cold start and reuses its own warm directory across rounds. The runner excludes one warm-up pair, alternates execution order and resamples whole pairs 10,000 times for 95% intervals. Without a baseline it reports only current measurements.

To compare guest architectures with one build, run the commands below. To compare revisions, supply a worker built from each revision and use the same guest on both sides.

```sh
CGO_ENABLED=0 go build -o /tmp/shell ./tools/perf/shell
go run ./tools/perf/paired -worker /tmp/shell -guest amd64 \
  -baseline /tmp/shell -baseline-guest arm64 -pairs 16 > paired.json
```

### Native Linux comparison

On each native Linux machine, run both sides inside the matching Alpine 3.24.4 environment, using the same minirootfs archive as the PodKit guest. Use one CPU for the whole run, including the child processes. The native mode executes the input scripts directly with the host's `/bin/sh` and checks the Alpine version, binary digests and full output before timing.

```sh
arch=$(go env GOARCH)
CGO_ENABLED=0 go build -o /tmp/shell ./tools/perf/shell
CGO_ENABLED=0 go build -o /tmp/paired ./tools/perf/paired
taskset -c 0 /tmp/paired -native -guest "$arch" -worker /tmp/shell -pairs 16 > "native-$arch.json"
```

Choose an available CPU from the machine's affinity mask. The same worker binary runs both sides. `linux-native-paired` uses the direct Linux process for `before` and PodKit for `after`. The four command ratios measure native time divided by PodKit time. Boot on the native side measures starting the verification worker in an already running Linux environment. Exclude that value when comparing container startup. Record the machine, kernel, page size, affinity and fixture hashes with the results.

## Multicore benchmark

[Multicore](multicore) runs the same number of guest threads and iterations for each side of a pair, checks the result and records process CPU time divided by wall time. A value above one indicates concurrent host CPU use. Run the [Go microbenchmarks](../../internal/linux/exec_bench_test.go) separately to check single-task overhead and compilation counts.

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
