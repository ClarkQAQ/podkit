package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestTraceExitRelease(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret, p.Stopped, p.next = true, true, p.ID
	private := uint64(p.mmap(0, memory.PageSize, 3, 0x22, 0, 0))
	shared := uint64(p.mmap(0, memory.PageSize, 3, 0x21, 0, 0))
	if !p.Put64(private, 42) || !p.Put64(shared, 18) {
		t.Fatal("initialize mappings")
	}
	checkCall(t, p, 2, 220, 17)
	q := p.tasks[2]
	defer q.exit(0, 0, nil)
	fd := uint64(p.addfd(&file{pidfd: q.ID}, 0, false))
	checkCall(t, p, 0, 117, 0x4206, 2, 0, ptraceTraceExit)
	checkCall(t, p, -22, 448, fd)
	checkCall(t, q, 0, 94, 23)
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	if uint32(p.Uint64(0x1800)) != 0x6057f {
		t.Fatal("missing PTRACE_EVENT_EXIT stop")
	}
	checkCall(t, p, 0, 117, 0x4201, 2, 0, 0x1900)
	if p.Uint64(0x1900) != 23<<8 {
		t.Fatal("incorrect exit event message")
	}
	checkCall(t, p, 0, 117, 2, 2, private, 0x1900)
	checkCall(t, p, -22, 448, fd, 1)
	checkCall(t, p, 0, 448, fd)
	checkCall(t, p, -5, 117, 2, 2, private, 0x1900)
	checkCall(t, p, 0, 117, 2, 2, shared, 0x1900)
	if p.Uint64(private) != 42 || p.Uint64(0x1900) != 18 {
		t.Fatal("reaped parent or shared page")
	}
	checkCall(t, p, 0, 448, fd)
	checkCall(t, p, 0, 117, 7, 2)
	checkCall(t, p, -3, 448, fd)
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	if uint32(p.Uint64(0x1800)) != 23<<8 {
		t.Fatal("lost exit status after resume")
	}
}

func TestTraceExitSharedSpace(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret, p.Stopped, p.next = true, true, p.ID
	checkCall(t, p, 2, 220, 0x100|17)
	q := p.tasks[2]
	defer q.exit(0, 0, nil)
	fd := uint64(p.addfd(&file{pidfd: q.ID}, 0, false))
	checkCall(t, p, 0, 117, 0x4206, 2, 0, ptraceTraceExit)
	q.fatalSignal(15)
	checkCall(t, p, 0, 117, 0x4201, 2, 0, 0x1900)
	if p.Uint64(0x1900) != 15 {
		t.Fatal("signal status")
	}
	checkCall(t, p, -22, 448, fd)
	checkCall(t, p, 0, 117, 17, 2)
	if !q.Exited || q.Signal != 15 || p.Space == nil {
		t.Fatal("detach did not finish the pending exit")
	}
}
