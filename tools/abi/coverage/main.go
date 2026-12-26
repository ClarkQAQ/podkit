// Command coverage audits PodKit's Linux syscall dispatch against v7.3.
package main

import (
	"bytes"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	linux := flag.String("linux", "", "verify against a local Linux v7.3 source tree")
	out := flag.String("out", "", "write all entries and routes to CSV")
	generate := flag.String("generate", "", "generate a pinned inventory from -linux")
	strict := flag.Bool("strict", false, "fail on missing routes or unobserved numbers in differential mode")
	guest := flag.String("guest", "", "directory with both PodKit reports and probe ELFs")
	native := flag.String("native", "", "directory with both native Linux reports")
	complete := flag.Bool("require-complete", false, "fail on unverified paths or differences")
	flag.Parse()
	if err := run(*linux, *out, *generate, *strict, *guest, *native, *complete); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(linux, out, generate string, strict bool, guest, native string, complete bool) error {
	if (guest == "") != (native == "") || complete && guest == "" || generate != "" && guest != "" {
		return fmt.Errorf("provide both -guest and -native for differential coverage, without -generate")
	}
	if generate != "" && linux == "" {
		return fmt.Errorf("-generate requires -linux")
	}
	if linux != "" {
		data, err := upstream(linux)
		if err != nil {
			return err
		}
		if generate != "" {
			return os.WriteFile(generate, data, 0644)
		}
		if !bytes.Equal(snapshot, data) {
			return fmt.Errorf("Linux v7.3 syscall inventory mismatch")
		}
	}
	calls, err := readSnapshot()
	if err != nil {
		return err
	}
	d, err := parseDispatch("internal/linux")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	var results map[syscall]evidence
	if guest != "" {
		results, err = measure(calls, guest, native)
		if err != nil {
			return err
		}
	}
	missing, err := audit(calls, d, &buf, os.Stdout, results)
	if err != nil {
		return err
	}
	if out != "" {
		if err = os.WriteFile(out, buf.Bytes(), 0644); err != nil {
			return err
		}
	}
	if (strict || complete) && missing > 0 {
		return fmt.Errorf("%d missing syscall routes", missing)
	}
	if results != nil {
		pending, incomplete, divergent := 0, 0, 0
		for _, s := range calls {
			switch results[s].status(s.upstream == "stub") {
			case "matched", "stub_verified":
			case "pending":
				pending++
			case "divergent":
				divergent++
			default:
				incomplete++
			}
		}
		if divergent > 0 || (strict || complete) && pending > 0 || complete && incomplete > 0 {
			return fmt.Errorf("%d divergent, %d pending, %d partial syscall entries", divergent, pending, incomplete)
		}
	}
	return nil
}

func audit(calls []syscall, d dispatch, output, summary io.Writer, results map[syscall]evidence) (int, error) {
	w := csv.NewWriter(output)
	columns := append(header, "dispatch", "route", "native_verification")
	if results != nil {
		columns = append(columns, "normal", "error", "boundary", "other", "differences", "missing_paths")
	}
	w.Write(columns)
	total := 0
	for _, table := range tables {
		routed, missing, stub := 0, 0, 0
		counts := map[string]int{}
		for _, s := range calls {
			if s.platform != table.platform {
				continue
			}
			status, path := d.route(s)
			e := results[s]
			state := e.status(s.upstream == "stub")
			counts[state]++
			fields := append(s.fields(), status, path, state)
			if results != nil {
				fields = append(fields, e.fields(s.upstream == "stub")...)
			}
			w.Write(fields)
			switch {
			case s.upstream == "stub":
				stub++
			case status == "routed":
				routed++
			default:
				missing++
			}
		}
		fmt.Fprintf(summary, "%s assigned=%d upstream_stubs=%d routed=%d missing=%d native_pending=%d", table.platform, routed+missing+stub, stub, routed, missing, counts["pending"])
		if results != nil {
			fmt.Fprintf(summary, " matched=%d stub_verified=%d partial=%d divergent=%d", counts["matched"], counts["stub_verified"], counts["partial"], counts["divergent"])
		}
		fmt.Fprintln(summary)
		total += missing
	}
	w.Flush()
	return total, w.Error()
}
