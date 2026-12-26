package main

import (
	"debug/elf"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/diff"
	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
)

// Minimal synthetic unit-test input. Native reference data is supplied by the caller.
func sample(source string) report.Report {
	r := report.Report{
		Schema: report.Schema, Platform: "linux/amd64", Source: source,
		ProbeSHA256: strings.Repeat("a", 64), Checks: make(map[string]report.Result),
	}
	for _, key := range diff.RequiredChecks {
		r.Checks[key] = report.Result{}
	}
	r.Checks["kernel.sysname"] = report.Result{Value: "Linux"}
	r.Checks["kernel.release"] = report.Result{Value: "7.3.0"}
	r.Checks["kernel.proc_release"] = r.Checks["kernel.release"]
	r.Checks["kernel.machine"] = report.Result{Value: "x86_64"}
	r.Checks["kernel.proc_ostype"] = r.Checks["kernel.sysname"]
	r.Checks["kernel.proc_version_matches"] = report.Result{Value: "true"}
	r.Checks["kernel.proc_build_matches"] = report.Result{Value: "true"}
	return r
}

func TestCompare(t *testing.T) {
	g, n := sample("podkit-interpreter"), sample("linux")
	g.Checks["file.missing"] = report.Result{Errno: 2}
	n.Checks["file.missing"] = report.Result{Errno: 13}
	g.Checks["file.extra"] = report.Result{}
	n.Checks["file.absent"] = report.Result{}
	n.Checks["context.uid"] = report.Result{Value: "1000"}
	c, err := diff.Compare(g, n)
	if err != nil {
		t.Fatal(err)
	}
	if !c.GuestOnTarget || !c.NativeOnTarget || c.Differences != 3 || c.ContextDifferences != 1 || len(c.Rows) != len(g.Checks)+1 {
		t.Fatalf("incorrect comparison summary %+v", c)
	}
	last := ""
	for _, row := range c.Rows {
		if row.Name <= last {
			t.Fatalf("unordered row %q after %q", row.Name, last)
		}
		last = row.Name
		want := "equal"
		switch row.Name {
		case "file.absent":
			want = "missing_guest"
		case "file.extra":
			want = "missing_native"
		case "file.missing", "context.uid":
			want = "different"
		}
		if row.Status != want || (row.Guest == nil) != (want == "missing_guest") || (row.Native == nil) != (want == "missing_native") {
			t.Errorf("%+v, want %s", row, want)
		}
		if row.Guest != nil && *row.Guest != g.Checks[row.Name] || row.Native != nil && *row.Native != n.Checks[row.Name] {
			t.Errorf("lost result for %s", row.Name)
		}
	}
}

func TestLocalVersionDifferences(t *testing.T) {
	g, n := sample("podkit-jit"), sample("linux")
	n.Checks["kernel.release"] = report.Result{Value: "7.3.0-070300-generic"}
	n.Checks["kernel.proc_release"] = n.Checks["kernel.release"]
	c, err := diff.Compare(g, n)
	if err != nil || c.Differences != 2 || c.LocalVersionDifferences != 2 {
		t.Fatalf("lost release differences: %+v %v", c, err)
	}
	for _, name := range []string{"kernel.proc_release", "kernel.proc_version_matches", "kernel.proc_build_matches", "kernel.machine"} {
		saved := n.Checks[name]
		n.Checks[name] = report.Result{Value: "wrong"}
		c, err = diff.Compare(g, n)
		n.Checks[name] = saved
		if err != nil || c.NativeOnTarget || c.LocalVersionDifferences != 0 {
			t.Fatalf("inconsistent %s counted as release suffix: %+v %v", name, c, err)
		}
	}
}

func TestInvalidReference(t *testing.T) {
	for name, edit := range map[string]func(*report.Report){
		"guest":   func(r *report.Report) { r.Source = "podkit-jit" },
		"arch":    func(r *report.Report) { r.Platform = "linux/arm64" },
		"schema":  func(r *report.Report) { r.Schema++ },
		"elf":     func(r *report.Report) { r.ProbeSHA256 = strings.Repeat("b", 64) },
		"missing": func(r *report.Report) { delete(r.Checks, "kernel.uname") },
		"errno":   func(r *report.Report) { r.Checks["bad"] = report.Result{Errno: -9} },
		"value":   func(r *report.Report) { r.Checks["bad"] = report.Result{Value: "x", Errno: 1} },
	} {
		t.Run(name, func(t *testing.T) {
			n := sample("linux")
			edit(&n)
			if _, err := diff.Compare(sample("podkit-jit"), n); err == nil {
				t.Fatal("invalid native report accepted")
			}
		})
	}
}

func TestComparisonExit(t *testing.T) {
	o := options{out: t.TempDir(), reference: t.TempDir(), arch: "amd64"}
	for _, tc := range []struct {
		release    string
		wantTarget bool
	}{
		{"7.3.0", true}, {"7.3.0-070300-generic", true}, {"7.3.0+", true},
		{"7.3.2-local", false}, {"7.3", false}, {"7.3.0.1", false}, {"7.30.0", false}, {"7.3.0-rc1", false}, {"7.3.bad", false}, {"6.12.0", false},
	} {
		t.Run(tc.release, func(t *testing.T) {
			for dir, source := range map[string]string{o.out: "podkit-jit", o.reference: "linux"} {
				r := sample(source)
				r.Checks["kernel.release"] = report.Result{Value: tc.release}
				r.Checks["kernel.proc_release"] = r.Checks["kernel.release"]
				if err := writeJSON(filepath.Join(dir, "amd64.json"), r); err != nil {
					t.Fatal(err)
				}
			}
			if err := o.run(t.Context()); (err == nil) != tc.wantTarget {
				t.Fatalf("target %t, got %v", tc.wantTarget, err)
			}
			b, err := os.ReadFile(filepath.Join(o.out, "amd64.diff.json"))
			if err != nil {
				t.Fatal(err)
			}
			var c diff.Comparison
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			if c.GuestOnTarget != tc.wantTarget || c.NativeOnTarget != tc.wantTarget || len(c.Rows) == 0 || c.Differences+c.ContextDifferences != 0 {
				t.Fatalf("incorrect comparison %+v", c)
			}
		})
	}
}

func checkSyscallCoverage(t *testing.T, r report.Report) {
	t.Helper()
	f, err := os.Open("coverage/linux-7.3.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	observed := map[string]bool{}
	for k := range r.Checks {
		if key, ok := strings.CutPrefix(k, "sys."); ok {
			name, rest, _ := strings.Cut(key, ".")
			kind, detail, _ := strings.Cut(rest, ".")
			if detail == "" || kind != "ok" && kind != "error" && kind != "edge" {
				t.Errorf("malformed observation %q", k)
			}
			observed[name] = true
		}
	}
	for _, s := range rows[1:] {
		if s[0] != r.Platform {
			continue
		}
		if !observed[s[2]] {
			t.Errorf("no observation for %s #%s %s", s[0], s[1], s[2])
		}
		if s[3] == "stub" {
			for _, label := range []string{"error.zero", "edge.ones"} {
				if v := r.Checks["sys."+s[2]+"."+label]; v.Errno != 38 {
					t.Errorf("stub %s %s: %+v", s[2], label, v)
				}
			}
		}
		delete(observed, s[2])
	}
	if len(observed) != 0 {
		t.Errorf("unknown syscall labels %v", observed)
	}
}

func TestGuestProbes(t *testing.T) {
	o := options{out: t.TempDir(), arch: "both", timeout: 2 * time.Minute, mountProfile: true}
	if err := o.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		arch, machine string
		elfMachine    elf.Machine
	}{
		{"arm64", "aarch64", elf.EM_AARCH64},
		{"amd64", "x86_64", elf.EM_X86_64},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			exe, err := elf.Open(filepath.Join(o.out, "probe-"+tc.arch))
			if err != nil {
				t.Fatal(err)
			}
			defer exe.Close()
			if exe.Machine != tc.elfMachine {
				t.Fatalf("unexpected machine %s", exe.Machine)
			}
			for _, p := range exe.Progs {
				if p.Type == elf.PT_INTERP {
					t.Fatal("probe requires a dynamic linker")
				}
			}
			r, err := diff.Read(o.out, tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			if r.Source != "podkit-jit" || r.Checks["kernel.release"].Value == "" || r.Checks["kernel.release"] != r.Checks["kernel.proc_release"] {
				t.Fatalf("source=%q uname=%+v proc=%+v", r.Source, r.Checks["kernel.release"], r.Checks["kernel.proc_release"])
			}
			checkSyscallCoverage(t, r)
			for name, want := range map[string]report.Result{
				"sys.mount.ok.tmpfs":                                  {},
				"sys.clock_settime.ok.past_grace":                     {},
				"sys.clock_settime.error.below_uptime":                {Errno: 22},
				"sys.clock_settime.ok.restore_grace":                  {},
				"sys.mkdirat.error.quota_clock_expired":               {Errno: 122},
				"sys.pwrite64.edge.quota_soft_clock_expired":          {Errno: 122},
				"sys.init_module.error.malformed_elf":                 {Errno: 8},
				"sys.finit_module.edge.writable":                      {Errno: 26},
				"sys.swapon.edge.zero_page":                           {Errno: 22},
				"sys.madvise.edge.guard_read_private":                 {Value: "signal=segmentation fault"},
				"sys.madvise.edge.guard_read_shared":                  {Value: "signal=segmentation fault"},
				"sys.pidfd_open.error.nonleader":                      {Errno: 2},
				"sys.process_madvise.error.remote_cold_ordinary":      {Errno: 1},
				"sys.process_madvise.error.remote_discard_privileged": {Errno: 22},
				"advice.content.dontfork":                             {Value: "[0 0]"},
				"advice.content.dofork":                               {Value: "[1 42]"},
				"advice.content.wipe":                                 {Value: "[1 0]"},
				"advice.content.keep":                                 {Value: "[1 42]"},
				"sys.madvise.edge.child_guard_private":                {Value: "14"},
				"sys.madvise.edge.populate_guard_shared":              {Errno: 14},
				"advice.content.removed_private":                      {Value: "[1 0]"},
				"advice.content.removed_shared":                       {Value: "[1 37]"},
				"sys.process_mrelease.ok.dying":                       {Value: "0"},
				"sys.process_mrelease.edge.stopped":                   {Errno: 22},
				"sys.process_mrelease.edge.zombie":                    {Errno: 3},
				"sys.process_mrelease.edge.repeat":                    {Value: "0"},
				"sys.ptrace.ok.exit_status":                           {Value: "5888"},
				"sys.ptrace.edge.before_release":                      {Value: "42"},
				"sys.ptrace.edge.after_release":                       {Errno: 5},
				"release.parent_page":                                 {Value: "42"},
				"release.exit":                                        {Value: "23"},
				"signal.sigsuspend_verified":                          {Value: "true"},
				"sys.setfsuid.error.foreign_unchanged":                {Value: "true"},
				"sys.setfsgid.error.foreign_unchanged":                {Value: "true"},
				"sys.rseq_slice_yield.ok.registered":                  {Errno: 38},
				"sys.map_shadow_stack.ok.page":                        {Errno: 95},
				"sys.restart_syscall.ok.after_sleep":                  {Value: "0"},
				"sys.restart_syscall.error.no_restart":                {Errno: 4},
				"sys.rt_sigreturn.error.bad_stack":                    {Value: "signal=segmentation fault"},
				"sys.execveat.ok.empty_path":                          {Value: "0"},
				"sys.msync.error.conflict":                            {Errno: 22},
				"sys.remap_file_pages.ok.original":                    {Value: "2"},
				"sys.membarrier.edge.all_registrations":               {Value: "340"},
				"sys.futex_waitv.ok.woken":                            {Value: "0"},
				"sys.futex_wait.ok.woken":                             {Value: "0"},
				"sys.io_cancel.ok.pending":                            {Errno: 115},
				"sys.getrandom.error.incompatible":                    {Errno: 22},
				"sys.lsm_get_self_attr.ok.query":                      {Value: "1"},
				"elf.auxv_consistent":                                 {Value: "true"},
				"elf.rseq_size":                                       {Value: "33"},
				"elf.rseq_align":                                      {Value: "64"},
				"rseq.legacy_reset":                                   {Value: "true"},
				"rseq.v2_reset":                                       {Value: "true"},
				"rseq.unaligned_v2":                                   {Errno: 22},
				"kernel.machine":                                      {Value: tc.machine},
				"kernel.release":                                      {Value: "7.3.0"},
				"kernel.proc_release":                                 {Value: "7.3.0"},
				"kernel.proc_version_matches":                         {Value: "true"},
				"kernel.proc_build_matches":                           {Value: "true"},
				"kernel.proc_ostype":                                  {Value: "Linux"},
				"thread.futex_wait_invalid_timeout":                   {Errno: 22},
				"thread.futex_waitv_invalid_timeout":                  {Errno: 22},
				"thread.futex_waitv_reserved":                         {Errno: 22},
				"thread.robust.list32_pending":                        {Value: "18446744069414584320"},
				"thread.robust.list64_pending":                        {Value: "0"},
				"thread.futex_wake_numa":                              {Value: "0"},
				"thread.futex_wake_bad_node":                          {Errno: 22},
				"thread.rseq_slice_yield":                             {Errno: 38},
				"rename.exchanged_data":                               {Value: "b"},
				"rename.old_mode":                                     {Value: "8192"},
				"rename.whiteout_link":                                {},
				"context.landlock.errata":                             {Value: "15"},
				"landlock.allow_whiteout":                             {},
				"landlock.deny_rename_whiteout":                       {Errno: 13},
				"landlock.allow_rename":                               {},
				"io_uring.query_requests":                             {Value: "65"},
				"io_uring.query_registers":                            {Value: "38"},
				"io_uring.query_bad_op":                               {Value: "-95"},
				"io_uring.query_scq_size":                             {Value: "16"},
				"io_uring.query_oversize":                             {Errno: 7},
				"file.fchroot_root":                                   {Errno: 1},
				"kernel.sysname":                                      {Value: "Linux"},
				"identity.resuid_consistent":                          {Value: "true"},
				"file.contents":                                       {Value: "0000616269"},
				"memory.zero_fill":                                    {Value: "true"},
				"thread.same_pid":                                     {Value: "true"},
				"thread.distinct_tid":                                 {Value: "true"},
				"signal.delivered":                                    {Value: "true"},
				"epoll.ready_event":                                   {Value: "73/1"},
				"epoll.oneshot":                                       {Value: "0"},
				"epoll.rearmed_event":                                 {Value: "73/1"},
				"splice.vmsplice":                                     {Value: "5"},
				"splice.tee_data":                                     {Value: "probe"},
				"splice.moved_data":                                   {Value: "probe"},
				"splice.input_drained":                                {Errno: 11},
				"bpf.hash.initial_lookup":                             {Errno: 2},
				"bpf.hash.metadata":                                   {Value: "true"},
				"bpf.hash.value":                                      {Value: "4660"},
				"bpf.hash.noexist_collision":                          {Errno: 17},
				"bpf.hash.after_delete":                               {Errno: 2},
				"bpf.hash.write_frozen":                               {Errno: 1},
				"bpf.array.initial_value":                             {Value: "0"},
				"bpf.array.first_index":                               {Value: "0"},
				"bpf.array.delete":                                    {Errno: 22},
				"bpf.array.write_frozen":                              {Errno: 1},
				"landlock.add_rule":                                   {},
				"landlock.empty_rule":                                 {Errno: 42},
				"fanotify.bad_fd":                                     {Errno: 9},
				"lsm.length_matches":                                  {Value: "true"},
				"seccomp.action_notify":                               {},
				"seccomp.action_unknown":                              {Errno: 95},
				"seccomp.notif_sizes":                                 {Value: "[80 24 64]"},
				"secret.one_page":                                     {Value: "true"},
				"secret.private":                                      {Errno: 22},
				"secret.shared":                                       {},
				"secret.kernel_copy":                                  {},
				"uffd.registration_supported":                         {Value: "true"},
				"uffd.empty_read":                                     {Errno: 11},
				"uffd.copy_existing":                                  {Errno: 17},
				"uffd.contents":                                       {Value: "true"},
				"context.shadow_stack.invalid_flags":                  {Errno: 95},
				"errno.close_bad_fd":                                  {Errno: 9},
				"errno.uname_null":                                    {Errno: 14},
				"errno.unknown_syscall":                               {Errno: 38},
			} {
				if got, ok := r.Checks[name]; !ok || got != want {
					t.Errorf("%s=%+v (present=%t), want %+v", name, got, ok, want)
				}
			}
			ldt, present := r.Checks["x86.modify_ldt.read_default"]
			if present != (tc.arch == "amd64") || present && ldt != (report.Result{Value: "128"}) {
				t.Errorf("default LDT on %s: %+v (present=%t)", tc.arch, ldt, present)
			}
			if tc.arch == "amd64" {
				for name, value := range map[string]string{
					"pkey.signal.xstate":          "[1179670611 2700 515 2696 515 1179670597]",
					"pkey.signal.xsave_roundtrip": "[1431655768 1431655768]",
					"pkey.signal.modified":        "[1431655768 1431655764 1431655768 1431655760]",
					"signal.pause_verified":       "true",
				} {
					if got := r.Checks[name]; got != (report.Result{Value: value}) {
						t.Errorf("%s=%+v, want %q", name, got, value)
					}
				}
			}
		})
	}
}
