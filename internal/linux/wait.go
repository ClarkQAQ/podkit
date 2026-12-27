package linux

import (
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func (t *task) leader() *task {
	if leader := t.tasks[t.Group]; leader != nil {
		return leader
	}
	return t
}

func (t *task) pgid() int {
	if t.PGID == 0 {
		return t.tgid()
	}
	return t.PGID
}

func (t *task) sid() int {
	if t.SID == 0 {
		return t.tgid()
	}
	return t.SID
}

func (t *task) processGroup(num uint64, pid, pgid int) int64 {
	p := t.leader()
	if num != 157 && pid != 0 {
		p = t.tasks[pid]
		if p == nil {
			return -3
		}
	}
	switch num {
	case 155:
		return int64(p.pgid())
	case 156:
		return int64(p.sid())
	case 157:
		if p.pgid() == p.ID {
			return -1
		}
		pgid = p.ID
	case 154:
		if pgid < 0 {
			return -22
		}
		if p.ID != p.Group || p.Group != t.Group && p.Parent != t.ID && p.Parent != t.Group {
			return -3
		}
		if p.sid() != t.sid() || p.sid() == p.ID {
			return -1
		}
		if pgid == 0 {
			pgid = p.ID
		}
		if pgid != p.ID {
			found := false
			for _, other := range t.tasks {
				if other.pgid() == pgid && other.sid() == t.sid() {
					found = true
					break
				}
			}
			if !found {
				return -1
			}
		}
	}
	for _, thread := range t.tasks {
		if thread.Group == p.Group {
			thread.PGID = pgid
			if num == 157 {
				thread.SID = pgid
				thread.Terminal = nil
				thread.Cmd.PTY = false
			}
		}
	}
	if num == 157 {
		return int64(pgid)
	}
	return 0
}

type resourceUsage struct {
	CPU    time.Duration
	MaxRSS uint64
}

func (t *task) sampleRSS() {
	if t.Space == nil {
		return
	}
	var kb uint64
	for _, page := range t.AllPages {
		if page.Data != nil {
			kb += memory.PageSize / 1024
		}
	}
	t.MaxRSS = max(t.MaxRSS, kb)
}

func (t *task) processCPU() time.Duration {
	leader := t.leader()
	total := leader.CPUTime + leader.ExitedCPU
	for _, thread := range t.tasks {
		if thread.Group == leader.Group && thread != leader && !thread.Exited {
			total += thread.CPUTime
		}
	}
	return total
}

// As in /proc, all measured guest execution is accounted as user time.
func (t *task) putUsage(ptr uint64, usage resourceUsage) int64 {
	var data [144]byte
	le.PutUint64(data[:], uint64(usage.CPU/time.Second))
	le.PutUint64(data[8:], uint64(usage.CPU%time.Second/time.Microsecond))
	le.PutUint64(data[32:], usage.MaxRSS)
	return t.copyout(ptr, data[:])
}

func (t *task) getrusage(who int32, ptr uint64) int64 {
	switch who {
	case -1:
		return t.putUsage(ptr, t.leader().Children)
	case 0, 1:
		t.sampleRSS()
		cpu := t.CPUTime
		if who == 0 {
			cpu = t.processCPU()
		}
		return t.putUsage(ptr, resourceUsage{CPU: cpu, MaxRSS: t.MaxRSS})
	}
	return -22
}

func (t *task) times(ptr uint64) int64 {
	if ptr != 0 {
		if err := t.words(ptr, uint64(t.processCPU()/clockTick), 0, uint64(t.leader().Children.CPU/clockTick), 0); err != 0 {
			return err
		}
	}
	return int64(time.Since(t.started) / clockTick)
}

const (
	wNoHang    = 1
	wStopped   = 2
	wExited    = 4
	wContinued = 8
	wNoWait    = 0x1000000
	wNoThread  = 0x20000000
	wAll       = 0x40000000
	wClone     = 0x80000000
	waitFlags  = wNoHang | wStopped | wContinued | wNoThread | wAll | wClone
)

func (t *task) childStatus() (signalInfo, uint32) {
	info := signalInfo{PID: uint32(t.ID), UID: t.UID, Utime: uint64(t.processCPU() / clockTick)}
	switch {
	case t.Exited && t.Signal != 0:
		info.Code, info.Status = 2, uint32(t.Signal)
		return info, info.Status
	case t.Exited:
		info.Code, info.Status = 1, uint32(t.ExitCode)
		return info, info.Status << 8
	case t.Ptrace != nil && t.Ptrace.Stop != 0:
		info.Code, info.Status = 4, uint32(t.Ptrace.Stop)
		return info, info.Status<<8 | 0x7f
	case t.ChildEvent == 18:
		info.Code, info.Status = 6, 18
		return info, 0xffff
	default:
		info.Code, info.Status = 5, uint32(t.ChildEvent)
		return info, info.Status<<8 | 0x7f
	}
}

func (t *task) notifyParent() {
	parent := t.tasks[t.Parent]
	if parent == nil || t.ID != t.Group {
		return
	}
	action := parent.Actions[17]
	if t.Exited || action[1]&1 == 0 { // SA_NOCLDSTOP
		info, _ := t.childStatus()
		parent.queueSignal(17, info)
	}
	if t.Exited && (action[0] == 1 || action[1]&2 != 0) { // SIG_IGN or SA_NOCLDWAIT
		delete(t.tasks, t.ID)
	}
	if parent.waiting {
		notifyReady(parent.wake)
		notifyReady(parent.Kernel.ready)
	}
}

type childWait struct {
	pid, pgid           int
	flags               uint32
	status, info, usage uint64
	waitID, nonblock    bool
}

func (t *task) wait(pid int32, status uint64, flags uint32, usage uint64) int64 {
	if flags & ^uint32(waitFlags) != 0 {
		return -22
	}
	w := childWait{flags: flags | wExited, status: status, usage: usage}
	switch {
	case pid > 0:
		w.pid = int(pid)
	case pid == 0:
		w.pgid = t.pgid()
	case pid == -1<<31:
		return -3
	case pid < -1:
		w.pgid = int(-pid)
	}
	return t.waitChild(w)
}

func (t *task) waitID(which, id int32, info uint64, flags uint32, usage uint64) int64 {
	if flags & ^uint32(waitFlags|wExited|wNoWait) != 0 || flags&(wStopped|wExited|wContinued) == 0 {
		return -22
	}
	w := childWait{flags: flags, info: info, usage: usage, waitID: true}
	switch which {
	case 0: // P_ALL
	case 1: // P_PID
		if id <= 0 {
			return -22
		}
		w.pid = int(id)
	case 2: // P_PGID
		if id < 0 {
			return -22
		}
		w.pgid = int(id)
		if id == 0 {
			w.pgid = t.pgid()
		}
	case 3: // P_PIDFD
		f := t.fds[int(id)]
		if f == nil || f.pidfd == 0 {
			return -9
		}
		w.pid = f.pidfd
		w.nonblock = f.flags&nonblock != 0
	default:
		return -22
	}
	return t.waitChild(w)
}

func (t *task) waitChild(w childWait) int64 {
	found := false
	// notifyParent targets the parent thread. A sibling's child or a
	// change of process group can affect other waits without notifying us.
	direct := w.pgid == 0
	for id, child := range t.tasks {
		if id != t.ID && child.Group == t.Group && w.flags&wNoThread == 0 {
			direct = false
		}
		if child.Group != id || w.pid != 0 && w.pid != id || w.pgid != 0 && w.pgid != child.pgid() {
			continue
		}
		if child.Parent != t.ID {
			parent := t.tasks[child.Parent]
			if w.flags&wNoThread != 0 || parent == nil || parent.Group != t.Group {
				continue
			}
		}
		found = true
		event := uint32(wStopped)
		if child.Exited {
			event = wExited
		} else if child.ChildEvent == 18 {
			event = wContinued
		} else if child.ChildEvent == 0 {
			continue
		}
		if w.flags&event == 0 && !(child.Ptrace != nil && child.Ptrace.Stop != 0 && event == wStopped) {
			continue
		}
		info, status := child.childStatus()
		if w.status != 0 && !t.Put32(w.status, status) {
			return -14
		}
		if w.info != 0 && t.putSiginfo(w.info, 17, info) != 0 {
			return -14
		}
		if w.usage != 0 {
			child.sampleRSS()
		}
		usage := resourceUsage{CPU: child.processCPU() + child.Children.CPU, MaxRSS: max(child.MaxRSS, child.Children.MaxRSS)}
		if w.usage != 0 && t.putUsage(w.usage, usage) != 0 {
			return -14
		}
		if w.flags&wNoWait == 0 {
			if child.Exited {
				acc := &t.leader().Children
				acc.CPU += usage.CPU
				acc.MaxRSS = max(acc.MaxRSS, usage.MaxRSS)
				delete(t.tasks, id)
			} else {
				child.ChildEvent = 0
			}
		}
		if w.waitID {
			return 0
		}
		return int64(id)
	}
	if !found {
		return -10
	}
	if w.flags&wNoHang != 0 {
		if w.info != 0 {
			return t.putSiginfo(w.info, 0, signalInfo{})
		}
		return 0
	}
	if w.nonblock {
		return -11
	}
	if direct {
		return t.blockOnEvent()
	}
	return t.block()
}
