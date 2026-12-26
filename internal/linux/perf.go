package linux

import (
	"cmp"
	"slices"
	"time"
)

const (
	perfDisabled      = 1
	perfInherit       = 2
	perfExcludeUser   = 1 << 4
	perfExcludeKernel = 1 << 5
	perfExcludeIdle   = 1 << 7
	perfOnExec        = 1 << 12
)

// Counting-only software events. The scheduler accounts guest slices,
// excluding host retries of a blocked guest syscall.
type perfEvent struct {
	ID, Leader              uint64
	PID, CPU                int
	Children                map[int]bool
	Config, Format, Flags   uint64
	Enabled, Running, Value uint64
	Stamp                   time.Duration
	k                       *Kernel
}

func (t *task) perfOpen(ptr uint64, pid, cpu, group int, flags uint64) int64 {
	if flags&^15 != 0 || pid < -1 || cpu < -1 || pid == -1 && cpu == -1 {
		return -22
	}
	var b [136]byte
	if !t.Read(ptr, b[:8]) {
		return -14
	}
	size := uint64(le.Uint32(b[4:]))
	if size == 0 {
		size = 64
	}
	if err := t.readStruct(ptr, size, 64, b[:]); err != 0 {
		if err == -14 || !t.Put32(ptr+4, uint32(len(b))) {
			return -14
		}
		return -7
	}
	if le.Uint32(b[:]) != 1 || le.Uint64(b[16:]) != 0 || le.Uint64(b[24:]) != 0 || flags&6 != 0 {
		return -95 // no PMU, sampling, output redirection or cgroups
	}
	if pid == 0 {
		pid = t.ID
	}
	if p := t.tasks[pid]; pid != -1 && (p == nil || p.Exited) {
		return -3
	}
	if cpu >= t.CPUs {
		return -19
	}
	e := &perfEvent{PID: pid, CPU: cpu, Config: le.Uint64(b[8:]), Format: le.Uint64(b[32:]), Flags: le.Uint64(b[40:])}
	switch e.Config {
	case 0, 1, 3, 4, 9: // cpu-clock, task-clock, context-switches, cpu-migrations, dummy
	default:
		return -95
	}
	if e.Format&^31 != 0 || e.Flags&perfInherit != 0 && e.Format&8 != 0 {
		return -22
	}
	if e.Flags&^(0xff|perfOnExec|1<<18|1<<20) != 0 {
		return -95
	}
	e.ID, e.Leader = t.perfID+1, t.perfID+1
	if group != -1 && flags&1 == 0 {
		f := t.fds[group]
		if f == nil || f.perf == nil {
			return -9
		}
		leader := f.perf
		if leader.ID != leader.Leader || leader.CPU != cpu || leader.PID != pid || e.Flags&12 != 0 {
			return -22
		}
		e.Leader = leader.ID
	}
	fd := t.addfd(&file{name: "anon_inode:[perf_event]", flags: 2, perf: e}, 0, flags&8 != 0)
	if fd >= 0 {
		e.Stamp = time.Since(t.started)
		t.registerPerf(e)
	}
	return fd
}

func (k *Kernel) registerPerf(e *perfEvent) {
	if k.perf == nil {
		k.perf = make(map[uint64]*perfEvent)
		k.perfActive = make([]int, k.CPUs)
	}
	k.perfID = max(k.perfID, e.ID)
	e.k = k
	k.perf[e.ID] = e
}

func (e *perfEvent) close() {
	if e.Leader == e.ID {
		e.syncCPU()
		for _, member := range e.k.perf {
			if member.Leader == e.ID {
				member.Leader = member.ID
			}
		}
	}
	delete(e.k.perf, e.ID)
	if len(e.k.perf) == 0 {
		e.k.perf, e.k.perfActive = nil, nil
	}
}

func (e *perfEvent) active() bool {
	leader := e.k.perf[e.Leader]
	return leader != nil && (leader.Flags|e.Flags)&perfDisabled == 0
}

func (e *perfEvent) matches(id int) bool {
	return e.PID == -1 || e.PID == id || e.Children[id]
}

// CPU-wide events run even when the guest CPU is idle.
func (e *perfEvent) syncCPU() {
	if e.PID != -1 {
		return
	}
	now := time.Since(e.k.started)
	for _, member := range e.k.perf {
		if member.Leader != e.Leader {
			continue
		}
		d := uint64(max(now-member.Stamp, 0))
		member.Stamp = now
		if member.active() {
			member.Enabled += d
			member.Running += d
			if member.Config <= 1 && member.Flags&(perfExcludeIdle|perfExcludeUser) == 0 {
				member.Value += d
			}
		}
	}
}

func (k *Kernel) accountPerf(t *task, elapsed time.Duration) {
	cpu := t.processor()
	prev := k.perfActive[cpu]
	yield := t.waiting || t.suspended() || t.Exited
	moved := t.PerfCPU > 0 && t.PerfCPU <= k.CPUs && t.PerfCPU != cpu+1
	k.perfActive[cpu] = t.ID
	if yield {
		k.perfActive[cpu] = 0
	}
	if moved && k.perfActive[t.PerfCPU-1] == t.ID {
		k.perfActive[t.PerfCPU-1] = 0
	}
	t.PerfCPU = cpu + 1
	for _, e := range k.perf {
		if !e.active() {
			continue
		}
		match := e.matches(t.ID)
		if e.PID != -1 && match {
			e.Enabled += uint64(elapsed)
		}
		if e.CPU != -1 && e.CPU != cpu {
			continue
		}
		if e.Config == 3 && e.Flags&perfExcludeKernel == 0 && prev != 0 && prev != t.ID && e.matches(prev) {
			e.Value++
		}
		if !match {
			continue
		}
		if e.PID != -1 {
			e.Running += uint64(elapsed)
		}
		switch e.Config {
		case 0, 1:
			if (e.PID != -1 || e.Flags&perfExcludeIdle != 0) && e.Flags&perfExcludeUser == 0 {
				e.Value += uint64(elapsed)
			}
		case 3, 4:
			if e.Flags&perfExcludeKernel == 0 && (e.Config == 3 && yield || e.Config == 4 && moved) {
				e.Value++
			}
		}
	}
}

func (t *task) perfIOCTL(e *perfEvent, req, arg uint64) int64 {
	switch req {
	case 0x80082407:
		return t.words(arg, e.ID)
	case 0x2400, 0x2401, 0x2403:
	default:
		return -95
	}
	if arg&^1 != 0 {
		return -22
	}
	e.syncCPU()
	for _, m := range t.perf {
		if m != e && (arg == 0 || m.Leader != e.Leader) {
			continue
		}
		switch req {
		case 0x2400:
			m.Flags &^= perfDisabled
		case 0x2401:
			m.Flags |= perfDisabled
		case 0x2403:
			m.Value = 0
		}
	}
	return 0
}

func (t *task) readPerf(e *perfEvent, addr, size uint64) int64 {
	e.syncCPU()
	group := e.Format&8 != 0
	members := []*perfEvent{e}
	var data []uint64
	if group {
		for _, other := range t.perf {
			if other != e && other.Leader == e.Leader {
				members = append(members, other)
			}
		}
		slices.SortFunc(members, func(a, b *perfEvent) int { return cmp.Compare(a.ID, b.ID) })
		data = append(data, uint64(len(members)))
	} else {
		data = append(data, e.Value)
	}
	if e.Format&1 != 0 {
		data = append(data, e.Enabled)
	}
	if e.Format&2 != 0 {
		data = append(data, e.Running)
	}
	for _, m := range members {
		if group {
			data = append(data, m.Value)
		}
		if e.Format&4 != 0 {
			data = append(data, m.ID)
		}
		if e.Format&16 != 0 {
			data = append(data, 0)
		}
	}
	n := uint64(len(data)) * 8
	if n > size {
		return -28
	}
	if err := t.words(addr, data...); err != 0 {
		return err
	}
	return int64(n)
}
