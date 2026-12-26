package main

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

const target = "7.3.0"

var targetRelease = regexp.MustCompile("^" + regexp.QuoteMeta(target) + "([+-][[:alnum:]_.+-]*)?$")

// These calls are unconditional. Dependent checks can be absent when their
// prerequisite syscall failed and must still appear in the comparison.
var requiredChecks = []string{
	"kernel.uname", "context.uid", "identity.proc_status", "file.open_dir", "thread.same_pid",
	"signal.probe_thread", "memory.mmap", "epoll.create", "errno.unknown_syscall",
}

type row struct {
	Name   string         `json:"name"`
	Status string         `json:"status"`
	Guest  *report.Result `json:"guest"`
	Native *report.Result `json:"native"`
}

type comparison struct {
	Platform           string `json:"platform"`
	GuestSource        string `json:"guest_source"`
	ProbeSHA256        string `json:"probe_sha256"`
	Target             string `json:"target"`
	GuestOnTarget      bool   `json:"guest_on_target"`
	NativeOnTarget     bool   `json:"native_on_target"`
	Differences        int    `json:"differences"`
	ContextDifferences int    `json:"context_differences"`
	Rows               []row  `json:"rows"`
}

func validate(r report.Report) error {
	if r.Schema != report.Schema || (r.Platform != "linux/arm64" && r.Platform != "linux/amd64") {
		return errors.New("invalid probe schema or platform")
	}
	if digest, err := hex.DecodeString(r.ProbeSHA256); err != nil || len(digest) != 32 {
		return errors.New("invalid probe SHA256")
	}
	for _, key := range requiredChecks {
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

func onTarget(r report.Report) bool {
	release := r.Checks["kernel.release"].Value
	return r.Checks["kernel.sysname"].Value == "Linux" && targetRelease.MatchString(release) && !strings.Contains(release, "-rc")
}

func compare(guest, native report.Report) (comparison, error) {
	var c comparison
	for _, r := range []report.Report{guest, native} {
		if err := validate(r); err != nil {
			return c, err
		}
	}
	if native.Source != "linux" || (guest.Source != "podkit-jit" && guest.Source != "podkit-interpreter") {
		return c, errors.New("expected a PodKit guest and a native Linux reference")
	}
	if guest.Platform != native.Platform || guest.ProbeSHA256 != native.ProbeSHA256 {
		return c, errors.New("reports must use the same platform and probe ELF")
	}
	c = comparison{
		Platform: guest.Platform, GuestSource: guest.Source, ProbeSHA256: guest.ProbeSHA256,
		Target: target, GuestOnTarget: onTarget(guest), NativeOnTarget: onTarget(native),
	}
	keys := maps.Clone(native.Checks)
	maps.Copy(keys, guest.Checks)
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		r := row{Name: name, Status: "equal"}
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
			}
		}
		c.Rows = append(c.Rows, r)
	}
	return c, nil
}

func readReport(dir, arch string) (report.Report, error) {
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

func (o options) compare(arch string) error {
	g, err := readReport(o.out, arch)
	if err != nil {
		return err
	}
	n, err := readReport(o.reference, arch)
	if err != nil {
		return err
	}
	c, err := compare(g, n)
	if err != nil {
		return err
	}
	path := filepath.Join(o.out, arch+".diff.json")
	if err := writeJSON(path, c); err != nil {
		return err
	}
	fmt.Printf("%s: %d rows, %d differences, %d context differences, guest=%q native=%q, %s\n",
		c.Platform, len(c.Rows), c.Differences, c.ContextDifferences, g.Checks["kernel.release"].Value, n.Checks["kernel.release"].Value, path)
	if !c.NativeOnTarget || !c.GuestOnTarget {
		return fmt.Errorf("Linux %s target not met (guest=%t native=%t)", target, c.GuestOnTarget, c.NativeOnTarget)
	}
	if c.Differences+c.ContextDifferences > 0 {
		return errors.New("reports differ")
	}
	return nil
}
