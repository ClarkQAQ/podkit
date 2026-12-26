// Package diff validates and compares PodKit and native Linux reports.
package diff

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
)

const Target = "7.3.0"

var targetRelease = regexp.MustCompile("^" + regexp.QuoteMeta(Target) + "(-[[:alnum:]_][[:alnum:]_.+-]*|[+][[:alnum:]_.+-]*)?$")

// These calls are unconditional. Dependent checks can be absent when their
// prerequisite syscall failed and must still appear in the comparison.
var RequiredChecks = []string{
	"kernel.uname", "kernel.release", "kernel.sysname", "kernel.machine", "kernel.proc_release",
	"kernel.proc_version_matches", "kernel.proc_ostype", "kernel.proc_build_matches",
	"context.uid", "identity.proc_status", "file.open_dir", "thread.same_pid",
	"signal.probe_thread", "memory.mmap", "epoll.create", "errno.unknown_syscall",
}

type Row struct {
	Name   string         `json:"name"`
	Status string         `json:"status"`
	Guest  *report.Result `json:"guest"`
	Native *report.Result `json:"native"`
}

type Comparison struct {
	Platform                string `json:"platform"`
	GuestSource             string `json:"guest_source"`
	ProbeSHA256             string `json:"probe_sha256"`
	Target                  string `json:"target"`
	GuestOnTarget           bool   `json:"guest_on_target"`
	NativeOnTarget          bool   `json:"native_on_target"`
	Differences             int    `json:"differences"`
	ContextDifferences      int    `json:"context_differences"`
	LocalVersionDifferences int    `json:"local_version_differences"`
	Rows                    []Row  `json:"rows"`
}

func Validate(r report.Report) error {
	if r.Schema != report.Schema || (r.Platform != "linux/arm64" && r.Platform != "linux/amd64") {
		return errors.New("invalid probe schema or platform")
	}
	if digest, err := hex.DecodeString(r.ProbeSHA256); err != nil || len(digest) != 32 {
		return errors.New("invalid probe SHA256")
	}
	for _, key := range RequiredChecks {
		if _, ok := r.Checks[key]; !ok {
			return fmt.Errorf("incomplete report, missing %q", key)
		}
	}
	for key, v := range r.Checks {
		if key == "" || v.Errno < 0 || v.Errno > 4095 || v.Errno != 0 && v.Value != "" {
			return fmt.Errorf("invalid observation %q", key)
		}
	}
	return nil
}

func OnTarget(r report.Report) bool {
	release := r.Checks["kernel.release"].Value
	machine := "aarch64"
	if r.Platform == "linux/amd64" {
		machine = "x86_64"
	}
	return r.Checks["kernel.uname"].Errno == 0 &&
		r.Checks["kernel.sysname"].Value == "Linux" && r.Checks["kernel.proc_ostype"].Value == "Linux" &&
		r.Checks["kernel.machine"].Value == machine && r.Checks["kernel.proc_release"].Value == release &&
		r.Checks["kernel.proc_version_matches"].Value == "true" && r.Checks["kernel.proc_build_matches"].Value == "true" &&
		targetRelease.MatchString(release) && !strings.Contains(release, "-rc")
}

func Compare(guest, native report.Report) (Comparison, error) {
	var c Comparison
	for _, r := range []report.Report{guest, native} {
		if err := Validate(r); err != nil {
			return c, err
		}
	}
	if native.Source != "linux" || (guest.Source != "podkit-jit" && guest.Source != "podkit-interpreter") {
		return c, errors.New("expected a PodKit guest and a native Linux reference")
	}
	if guest.Platform != native.Platform || guest.ProbeSHA256 != native.ProbeSHA256 {
		return c, errors.New("reports must use the same platform and probe ELF")
	}
	c = Comparison{
		Platform: guest.Platform, GuestSource: guest.Source, ProbeSHA256: guest.ProbeSHA256,
		Target: Target, GuestOnTarget: OnTarget(guest), NativeOnTarget: OnTarget(native),
	}
	keys := maps.Clone(native.Checks)
	maps.Copy(keys, guest.Checks)
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		r := Row{Name: name, Status: "equal"}
		g, hasGuest := guest.Checks[name]
		n, hasNative := native.Checks[name]
		if hasGuest {
			r.Guest = &g
		}
		if hasNative {
			r.Native = &n
		}
		switch {
		case !hasGuest:
			r.Status = "missing_guest"
		case !hasNative:
			r.Status = "missing_native"
		case g != n:
			r.Status = "different"
		}
		if r.Status != "equal" {
			if strings.HasPrefix(name, "context.") {
				c.ContextDifferences++
			} else {
				c.Differences++
				// Preserve both raw values and the strict exit status. Only
				// identify suffixes when uname and procfs agree on each side.
				if c.GuestOnTarget && c.NativeOnTarget && (name == "kernel.release" || name == "kernel.proc_release") {
					c.LocalVersionDifferences++
				}
			}
		}
		c.Rows = append(c.Rows, r)
	}
	return c, nil
}

func Read(dir, arch string) (report.Report, error) {
	var r report.Report
	name := filepath.Join(dir, arch+".json")
	data, err := os.ReadFile(name)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("%s: %w", name, err)
	}
	if r.Platform != "linux/"+arch {
		return r, fmt.Errorf("%s: wrong platform %q", name, r.Platform)
	}
	return r, nil
}
