package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/diff"
)

type evidence struct {
	normal, failure, boundary int
	differences, other        int
}

func (e evidence) status(stub bool) string {
	switch {
	case e.differences != 0:
		return "divergent"
	case e == (evidence{}):
		return "pending"
	case stub && e.failure > 0 && e.boundary > 0:
		return "stub_verified"
	case !stub && e.normal > 0 && e.failure > 0 && e.boundary > 0:
		return "matched"
	default:
		return "partial"
	}
}

func (e evidence) fields(stub bool) []string {
	var missing []string
	if !stub && e.normal == 0 {
		missing = append(missing, "normal")
	}
	if e.failure == 0 {
		missing = append(missing, "error")
	}
	if e.boundary == 0 {
		missing = append(missing, "boundary")
	}
	return []string{strconv.Itoa(e.normal), strconv.Itoa(e.failure), strconv.Itoa(e.boundary), strconv.Itoa(e.other), strconv.Itoa(e.differences), strings.Join(missing, "|")}
}

// Count paths from the observed results. An expected success returning the
// same errno on both sides is an observation, but not a successful path.
func (e *evidence) observe(kind string, r diff.Row, stub bool) {
	if r.Status != "equal" || r.Native == nil || r.Guest == nil || stub && r.Native.Errno != 38 {
		e.differences++
		return
	}
	switch {
	case stub && !strings.HasSuffix(r.Name, ".error.zero") && !strings.HasSuffix(r.Name, ".edge.ones"):
		e.other++
	// Linux io_cancel returns EINPROGRESS after accepting a cancellation.
	case r.Name == "sys.io_cancel.ok.pending" && r.Native.Errno == 115:
		e.normal++
	// These calls report failure by leaving the original value unchanged.
	case (r.Name == "sys.brk.error.limit" || r.Name == "sys.setfsuid.error.foreign_unchanged" ||
		r.Name == "sys.setfsgid.error.foreign_unchanged") && r.Native.Value == "true":
		e.failure++
	case r.Name == "sys.rt_sigreturn.error.bad_stack" && r.Native.Value == "signal=segmentation fault":
		e.failure++
	case r.Name == "sys.uretprobe.error.direct" && r.Native.Value == "signal=illegal instruction":
		e.failure++
	case kind == "ok" && r.Native.Errno == 0 && !strings.HasPrefix(r.Native.Value, "signal="):
		e.normal++
	case kind == "error" && r.Native.Errno != 0:
		e.failure++
	case kind == "edge":
		e.boundary++
	default:
		e.other++
	}
}

// A successful pause or sigsuspend ends with EINTR. Check the delivered
// signal and restored mask so that an unrelated interruption cannot pass.
func signalCheck(name string) string {
	switch name {
	case "sys.rt_sigsuspend.ok.interrupted":
		return "signal.sigsuspend_verified"
	case "sys.pause.ok.interrupted":
		return "signal.pause_verified"
	case "sys.pause.edge.ignored_arguments":
		return "signal.pause_edge_verified"
	}
	return ""
}

func measure(calls []syscall, guest, native string) (map[syscall]evidence, error) {
	results := make(map[syscall]evidence)
	var engine string
	for _, table := range tables {
		arch := strings.TrimPrefix(table.platform, "linux/")
		g, err := diff.Read(guest, arch)
		if err != nil {
			return nil, err
		}
		n, err := diff.Read(native, arch)
		if err != nil {
			return nil, err
		}
		c, err := diff.Compare(g, n)
		if err != nil {
			return nil, err
		}
		if engine != "" && engine != c.GuestSource {
			return nil, fmt.Errorf("mixed guest engines %s and %s", engine, c.GuestSource)
		}
		engine = c.GuestSource
		if !c.GuestOnTarget || !c.NativeOnTarget {
			return nil, fmt.Errorf("%s: need Linux %s on both sides", arch, diff.Target)
		}
		elf, err := os.ReadFile(filepath.Join(guest, "probe-"+arch))
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", sha256.Sum256(elf)) != g.ProbeSHA256 {
			return nil, fmt.Errorf("%s: probe ELF hash mismatch", arch)
		}
		byName := map[string]syscall{}
		for _, s := range calls {
			if s.platform == table.platform {
				byName[s.name] = s
			}
		}
		for _, r := range c.Rows {
			key, ok := strings.CutPrefix(r.Name, "sys.")
			if !ok {
				continue
			}
			name, rest, _ := strings.Cut(key, ".")
			kind, label, _ := strings.Cut(rest, ".")
			s, found := byName[name]
			if !found || label == "" || (kind != "ok" && kind != "error" && kind != "edge") {
				return nil, fmt.Errorf("%s: invalid syscall key %q", arch, r.Name)
			}
			if via, ok := strings.CutPrefix(label, "via."); ok {
				if strings.HasPrefix(via, "sys.") {
					return nil, fmt.Errorf("recursive observation reference %q", r.Name)
				}
				gr, gok := g.Checks[via]
				nr, nok := n.Checks[via]
				if r.Guest != nil && (!gok || *r.Guest != gr) || r.Native != nil && (!nok || *r.Native != nr) {
					return nil, fmt.Errorf("invalid observation reference %q", r.Name)
				}
			}
			e := results[s]
			if key := signalCheck(r.Name); key != "" {
				gv, nv := g.Checks[key], n.Checks[key]
				switch {
				case r.Status != "equal" || gv != nv:
					e.differences++
				case r.Native.Errno != 4 || nv.Value != "true":
					e.other++
				case kind == "edge":
					e.boundary++
				default:
					e.normal++
				}
			} else {
				e.observe(kind, r, s.upstream == "stub")
			}
			results[s] = e
		}
	}
	return results, nil
}
