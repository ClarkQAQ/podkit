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
	strict := flag.Bool("strict", false, "fail if an upstream entry lacks a route")
	flag.Parse()
	if err := run(*linux, *out, *generate, *strict); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(linux, out, generate string, strict bool) error {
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
	missing, err := audit(calls, d, &buf, os.Stdout)
	if err != nil {
		return err
	}
	if out != "" {
		if err = os.WriteFile(out, buf.Bytes(), 0644); err != nil {
			return err
		}
	}
	if strict && missing > 0 {
		return fmt.Errorf("%d missing syscall routes", missing)
	}
	return nil
}

func audit(calls []syscall, d dispatch, output, summary io.Writer) (int, error) {
	w := csv.NewWriter(output)
	w.Write(append(header, "dispatch", "route", "native_verification"))
	total := 0
	for _, table := range tables {
		routed, missing, stub := 0, 0, 0
		for _, s := range calls {
			if s.platform != table.platform {
				continue
			}
			status, path := d.route(s)
			w.Write(append(s.fields(), status, path, "pending"))
			switch {
			case s.upstream == "stub":
				stub++
			case status == "routed":
				routed++
			default:
				missing++
			}
		}
		fmt.Fprintf(summary, "%s assigned=%d upstream_stubs=%d routed=%d missing=%d native_pending=%d\n", table.platform, routed+missing+stub, stub, routed, missing, routed+missing+stub)
		total += missing
	}
	w.Flush()
	return total, w.Error()
}
