package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestProcessMemoryPIDFD(t *testing.T) {
	p := notificationTask(t)
	const high, thread, group = 1 << 32, ^uint64(9999), ^uint64(10000)
	self := uint64(p.addfd(&file{pidfd: p.ID}, 0, true))
	p.words(0x1000, 0x3000, 31)
	for _, fd := range []uint64{thread, group, high | self} {
		checkCall(t, p, 31, 440, fd, 0x1000, high|1, high|3, high)
		checkCall(t, p, -22, 448, fd, high)
	}
	q := ipcPeer(p)
	q.Group = p.ID
	checkCall(t, p, -2, 434, uint64(q.ID))
	const nonleader = 1
	checkCall(t, p, nonleader, 434, uint64(q.ID), 0x80)
	checkCall(t, p, -3, 440, nonleader)
	checkCall(t, p, -3, 448, nonleader)
	checkCall(t, p, -22, 448, 99, 1)
	checkCall(t, p, -9, 448, 99, high)
}

func TestProcessMadviseImport(t *testing.T) {
	p := notificationTask(t)
	const fd, bad = ^uint64(9999), ^uint64(0)
	checkCall(t, p, -22, 440, bad, 1, 1, 0, 1)
	checkCall(t, p, -14, 440, bad, 1, 1)
	checkCall(t, p, -22, 440, bad, 1, 1025)
	checkCall(t, p, -9, 440, bad, 0, 0, bad)
	checkCall(t, p, -22, 440, fd, 0, 0, bad)
	p.words(0x1000, 0x3000, 11, bad, 1)
	checkCall(t, p, -14, 440, fd, 0x1000, 2)
	p.words(0x1000, bad, 0, 0, bad)
	checkCall(t, p, -14, 440, fd, 0x1000, 1)
	checkCall(t, p, -22, 440, fd, 0x1000, 2)
	p.words(0x1000, 1, 0, 0x3000, 11, 1, 0, 0x4000, 7)
	checkCall(t, p, 0, 440, fd, 0x1000, 1)
	checkCall(t, p, -22, 440, fd, 0x1000, 2)
	checkCall(t, p, 18, 440, fd, 0x1010, 3)
	const limit = 1<<31 - memory.PageSize
	p.words(0x1000, 0, limit-9, 0x3000, 11)
	vec, err := p.adviceVectors(0x1000, 2)
	if err != 0 || len(vec) != 2 || vec[1].size != 9 {
		t.Fatalf("MAX_RW_COUNT: %v, errno %d", vec, err)
	}
	p.words(0x1000, 0, 1<<63-1)
	checkCall(t, p, -9, 440, bad, 0x1000, 1)
	checkCall(t, p, -14, 440, bad, 0x1000, 2)
}

func TestProcessMadviseRemote(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	fd := uint64(p.addfd(&file{pidfd: q.ID}, 0, true))
	p.words(0x1000, 0x3000, 11)
	checkCall(t, p, -22, 440, fd, 0, 0, 4)
	for _, advice := range []uint64{3, 20, 21, 25} {
		checkCall(t, p, -1, 440, fd, 0, 0, advice)
	}
	p.EffectiveCaps = 1 << capSysNice
	checkCall(t, p, 11, 440, fd, 0x1000, 1, 3)
	checkCall(t, p, -22, 440, fd, 0x1000, 1, 4)
	q.PermittedCaps = 1 << capSetUID
	checkCall(t, p, -13, 440, fd, 0, 0, 4)
	p.EffectiveCaps |= q.PermittedCaps
	q.UID = 23
	checkCall(t, p, -13, 440, fd, 0, 0, 3)
	p.FSUID = &q.UID
	checkCall(t, p, 11, 440, fd, 0x1000, 1, 3)
	q.GroupIDs = &savedIDs{Saved: 23}
	checkCall(t, p, -13, 440, fd, 0, 0, 3)
	p.EffectiveCaps = 1 << capSysAdmin
	checkCall(t, p, -1, 440, fd, 0, 0, 3)
	p.EffectiveCaps = 0
	q.Space = p.Space
	checkCall(t, p, 11, 440, fd, 0x1000, 1, 0)
}
