# Directory disk measurements

Use a fresh process per operation to keep the initial disk creation out of
the peak RSS for later reads. The fixture uses Linux ARM64 Alpine, one
virtual CPU, 1 GiB per address space, a 1 GiB aggregate resident limit and
two added files. The payload contains deterministic pseudorandom bytes.
The two-byte probe consumes one additional 4 KiB page.

From the Podkit root on macOS, run the following commands. On Linux use
`/usr/bin/time -v` and convert the RSS from KiB.

```bash
out="$(mktemp -d)"
go build -o "$out/disk" ./tools/perf/disk
for size in 0 256 3072; do
  dir="$out/layer-$size"
  "$out/disk" -dir "$dir" -size "$size" create
  for op in list read stream boot; do
    /usr/bin/time -l "$out/disk" -dir "$dir" "$op"
  done
  if [ "$size" -gt 0 ]; then
    /usr/bin/time -l "$out/disk" -dir "$dir" rewrite
  fi
done
```

The tool keeps fixtures in `$out` for inspection. `-legacy` routes list,
read and stream through a VM. On a current build that VM can itself defer
dense extents. The historical baseline below was measured before adding
demand loading to VM open.

## Sample run

These are single measurements from a 48 GiB macOS ARM64 host using Go
1.27.5. Host filesystem caches were left in place. Time starts before
opening the view or VM, after selecting the local Alpine fixture. Peak RSS
covers the whole worker process. Each table cell gives elapsed milliseconds
and peak MiB. These measurements describe this host and workload.

| Operation | Empty payload | 256 MiB | 3 GiB |
| --- | ---: | ---: | ---: |
| Offline root listing | 15.17 / 33.36 | 13.92 / 33.34 | 13.54 / 33.53 |
| Offline probe read | 16.15 / 33.28 | 14.55 / 33.31 | 13.07 / 33.34 |
| Offline stream with SHA-256 | 16.37 / 33.11 | 390.59 / 78.27 | 2812.69 / 78.69 |
| Cold VM open | 25.60 / 35.45 | 32.39 / 35.98 | 15.41 / 36.42 |
| Random byte write, close and offline reread | — | 54.30 / 120.70 | 56.75 / 120.19 |

The 3 GiB stream returned its first byte in 16.58 ms and processed
1,092 MiB/s including hashing. Cold VM open followed by `/bin/cat /probe`
finished in 17.24 ms. The random write changed offset 2,478,324,772. Its
elapsed column ends on rereading that byte. A second pass verified all
unrelated bytes by hashing the full stream with the original byte restored
in the hash input. Peak RSS includes this verification pass.

| 3 GiB payload | Eager VM baseline, ms / MiB | New path, ms / MiB | Distinct data extents needed, before → after |
| --- | ---: | ---: | ---: |
| List | 2108.85 / 2210.42 | 13.54 / 33.53 | 385 → 0 |
| Probe read | 1729.63 / 3189.41 | 13.07 / 33.34 | 385 → 1 |
| Stream | 2934.80 / 3188.59 | 2812.69 / 78.69 | 385 → 384 |
| Cold open, then probe command | 1516.17 / 3190.06 | 17.24 / 36.42 | 385 → 1 |
| Random write and reread | 4269.89 / 6012.66 | 56.75 / 120.19 | 385 + 1 → 1 + 1 |

Extent counts describe logical payload access before the additional
verification pass. The fixture has 384 dense 8 MiB extents and one probe
extent. The cold open itself only checks file metadata. Listing succeeded
with all extent files absent from a test fixture, and the probe read
succeeded with just its own extent available. The large stream failed when
its extent was absent. Physical disk reads were not measured.

These runs cover a dense directory disk. Sparse data, large base images,
snapshots and operations that change the shape of an existing file have
different host costs. Run `go test ./internal/vfs ./oci -run
'TestDemandDisk|TestFileView|TestDirectoryExtents'` for the corresponding
correctness and failure cases.
