package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/diff"
	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
)

func TestObservedPaths(t *testing.T) {
	var e evidence
	observe := func(name, kind string, err int, stub bool) {
		v := report.Result{Errno: err}
		e.observe(kind, diff.Row{Name: name, Status: "equal", Native: &v, Guest: &v}, stub)
	}
	if e.status(false) != "pending" {
		t.Fatal(e)
	}
	observe("", "ok", 1, false)
	observe("", "error", 0, false)
	observe("", "edge", 22, false)
	if e.other != 2 || e.normal != 0 || e.failure != 0 || e.status(false) != "partial" {
		t.Fatal(e)
	}
	observe("", "ok", 0, false)
	observe("", "error", 1, false)
	if e.status(false) != "matched" {
		t.Fatal(e)
	}
	e.observe("edge", diff.Row{Status: "missing_guest"}, false)
	if e.status(false) != "divergent" {
		t.Fatal(e)
	}
	e = evidence{}
	observe("sys.lookup_dcookie.error.zero", "error", 38, true)
	observe("sys.lookup_dcookie.edge.other", "edge", 38, true)
	if e.status(true) != "partial" {
		t.Fatal(e)
	}
	if got := e.fields(true)[5]; got != "boundary" {
		t.Fatal(got)
	}
	observe("sys.lookup_dcookie.edge.ones", "edge", 38, true)
	if e.status(true) != "stub_verified" {
		t.Fatal(e)
	}
	observe("sys.lookup_dcookie.edge.ones", "edge", 22, true)
	if e.status(true) != "divergent" {
		t.Fatal(e)
	}
	e = evidence{}
	observe("sys.io_cancel.ok.pending", "ok", 115, false)
	observe("sys.open.ok.pending", "ok", 115, false)
	if e.normal != 1 || e.other != 1 {
		t.Fatal(e)
	}
	for _, tc := range []struct{ key, value string }{
		{"sys.brk.error.limit", "true"},
		{"sys.setfsuid.error.foreign_unchanged", "true"},
		{"sys.setfsgid.error.foreign_unchanged", "true"},
		{"sys.rt_sigreturn.error.bad_stack", "signal=segmentation fault"},
		{"sys.uretprobe.error.direct", "signal=illegal instruction"},
	} {
		var e evidence
		v := report.Result{Value: tc.value}
		row := diff.Row{Name: tc.key, Status: "equal", Native: &v, Guest: &v}
		e.observe("error", row, false)
		v.Value = "false"
		e.observe("error", row, false)
		if e.failure != 1 || e.other != 1 {
			t.Fatal(tc.key, e)
		}
	}
}

func TestMeasureRequiresComparableEvidence(t *testing.T) {
	calls, err := readSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	guest, native := t.TempDir(), t.TempDir()
	write := func(dir, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var amd report.Report
	save := func(dir, arch string, r report.Report) {
		t.Helper()
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		write(dir, arch+".json", b)
	}
	for arch, machine := range map[string]string{"arm64": "aarch64", "amd64": "x86_64"} {
		data := []byte("fixture-" + arch)
		write(guest, "probe-"+arch, data)
		r := report.Report{Schema: report.Schema, Platform: "linux/" + arch, ProbeSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Checks: map[string]report.Result{}}
		for _, k := range diff.RequiredChecks {
			r.Checks[k] = report.Result{}
		}
		for k, v := range map[string]string{"kernel.release": "7.3.0", "kernel.proc_release": "7.3.0", "kernel.machine": machine, "kernel.sysname": "Linux", "kernel.proc_ostype": "Linux", "kernel.proc_build_matches": "true", "kernel.proc_version_matches": "true"} {
			r.Checks[k] = report.Result{Value: v}
		}
		r.Checks["sys.close.ok.via.file.open_dir"] = report.Result{}
		r.Checks["sys.close.error.badfd"] = report.Result{Errno: 9}
		r.Checks["sys.close.edge.twice"] = report.Result{Errno: 9}
		r.Source = "linux"
		save(native, arch, r)
		r.Source = "podkit-jit"
		save(guest, arch, r)
		if arch == "amd64" {
			amd = r
		}
	}
	results, err := measure(calls, guest, native)
	if err != nil || len(results) != 2 {
		t.Fatal(results, err)
	}
	for s, e := range results {
		if s.name != "close" || e.status(false) != "matched" {
			t.Fatal(s, e)
		}
	}
	for _, tc := range []struct {
		verify string
		errno  int
		want   evidence
	}{
		{"true", 4, evidence{normal: 1}},
		{"true", 0, evidence{other: 1}},
		{"false", 4, evidence{other: 1}},
	} {
		amd.Checks["sys.pause.ok.interrupted"] = report.Result{Errno: tc.errno}
		amd.Checks["signal.pause_verified"] = report.Result{Value: tc.verify}
		amd.Source = "linux"
		save(native, "amd64", amd)
		amd.Source = "podkit-jit"
		save(guest, "amd64", amd)
		got, err := measure(calls, guest, native)
		if err != nil || len(got) != 3 {
			t.Fatal(err, got)
		}
		for s, e := range got {
			if s.name == "pause" && e != tc.want {
				t.Fatal(tc, e)
			}
		}
	}
	delete(amd.Checks, "sys.pause.ok.interrupted")
	delete(amd.Checks, "signal.pause_verified")
	amd.Source = "linux"
	save(native, "amd64", amd)
	amd.Source = "podkit-jit"
	amd.Checks["sys.close.error.badfd"] = report.Result{Errno: 22}
	delete(amd.Checks, "sys.close.edge.twice")
	save(guest, "amd64", amd)
	results, err = measure(calls, guest, native)
	if err != nil {
		t.Fatal(err)
	}
	for s, e := range results {
		if s.platform == "linux/amd64" && e.differences != 2 {
			t.Fatal(e)
		}
	}
	reject := func(reason string) {
		t.Helper()
		save(guest, "amd64", amd)
		if _, err := measure(calls, guest, native); err == nil {
			t.Fatal("accepted " + reason)
		}
	}
	amd.Source = "podkit-interpreter"
	reject("mixed engines")
	amd.Source = "podkit-jit"
	amd.Checks["kernel.machine"] = report.Result{Value: "aarch64"}
	reject("wrong architecture")
	amd.Checks["kernel.machine"] = report.Result{Value: "x86_64"}
	for _, k := range []string{"sys.unknown_syscall.ok.a", "sys.close.fake.a", "sys.close.edge.", "sys.close.ok.via.absent"} {
		amd.Checks[k] = report.Result{}
		reject(k)
		delete(amd.Checks, k)
	}
	write(guest, "probe-amd64", []byte("modified"))
	reject("modified probe")
}
