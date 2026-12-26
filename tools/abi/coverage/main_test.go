package main

import (
	"bytes"
	"encoding/csv"
	"path/filepath"
	"testing"
)

func TestLinux73(t *testing.T) {
	calls, err := readSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		platform     string
		count, stubs int
		names        map[int]string
	}{
		{"linux/arm64", 328, 2, map[int]string{0: "io_setup", 38: "renameat", 63: "read", 163: "getrlimit", 447: "memfd_secret", 472: "fchroot"}},
		{"linux/amd64", 386, 17, map[int]string{0: "read", 2: "open", 206: "io_setup", 335: "uretprobe", 336: "uprobe", 472: "fchroot"}},
	} {
		names := make(map[int]string)
		stubs := 0
		for _, s := range calls {
			if s.platform != tc.platform {
				continue
			}
			if names[s.number] != "" || s.number > 472 {
				t.Fatalf("unexpected entry %+v", s)
			}
			names[s.number] = s.name
			if s.upstream == "stub" {
				stubs++
			}
		}
		if len(names) != tc.count || stubs != tc.stubs {
			t.Fatalf("%s: %d entries and %d stubs", tc.platform, len(names), stubs)
		}
		for n, name := range tc.names {
			if names[n] != name {
				t.Errorf("%s #%d: got %q, want %q", tc.platform, n, names[n], name)
			}
		}
	}
}

func TestRoutes(t *testing.T) {
	d, err := parseDispatch(filepath.Join("..", "..", "..", "internal", "linux"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		platform string
		nr       int
		route    string
	}{
		{"linux/arm64", 0, "syscall(0)"},
		{"linux/arm64", 198, "socketcall(198)"},
		{"linux/amd64", 0, "syscall(63)"},
		{"linux/amd64", 2, "syscall(56)"},
		{"linux/amd64", 33, "legacyX86+syscall(24)"},
		{"linux/amd64", 53, "socketcall(199)"},
		{"linux/amd64", 158, "legacyX86"},
		{"linux/amd64", 206, "syscall(0)"},
		{"linux/amd64", 472, "syscall(472)"},
	} {
		status, route := d.route(syscall{platform: tc.platform, number: tc.nr})
		if status != "routed" || route != tc.route {
			t.Errorf("%s #%d got %s %s, want %s", tc.platform, tc.nr, status, route, tc.route)
		}
	}
	calls, err := readSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if call.upstream == "stub" {
			continue
		}
		if status, route := d.route(call); status != "routed" {
			t.Errorf("%s #%d %s has no handler (target %q)", call.platform, call.number, call.name, route)
		}
	}
	// A translation to a missing target is not a routed syscall.
	delete(d.generic, 63)
	if status, _ := d.route(syscall{platform: "linux/amd64", number: 0}); status != "missing" {
		t.Fatal("unhandled translation counted")
	}
}

func TestAudit(t *testing.T) {
	calls, err := readSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var output, summary bytes.Buffer
	d := dispatch{generic: map[int]string{63: "syscall"}, x86: map[int]int{0: 63}}
	n, err := audit(calls, d, &output, &summary, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(calls)-19-2 {
		t.Fatalf("missing count %d: %s", n, &summary)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(calls)+1 {
		t.Fatal("incomplete report")
	}
	for _, row := range rows[1:] {
		if row[6] != "pending" {
			t.Fatalf("unexpected verification claim %s", row)
		}
	}
}
