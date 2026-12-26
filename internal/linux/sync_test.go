package linux

import (
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func ipcPeer(p *task) *task {
	id := len(p.tasks) + 1
	q := &task{Kernel: p.Kernel, Space: p.Fork(), ctx: p.ctx, taskState: taskState{ID: id, Group: id, Parent: p.ID, Dir: "/"}, fds: map[int]*file{}, clo: map[int]bool{}}
	p.tasks[id] = q
	return q
}

func checkBlocked(t *testing.T, p *task, num uint64, args ...uint64) {
	t.Helper()
	var regs [6]uint64
	copy(regs[:], args)
	p.waiting = false
	if got := p.syscall(num, regs); got != 0 || !p.waiting {
		t.Fatalf("syscall %d %x: got %d waiting=%t", num, args, got, p.waiting)
	}
}

func TestSharedFutex(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 0x21, ^uint64(0))
	p.Put32(0x6000, 1)
	q := ipcPeer(p)
	checkBlocked(t, q, 98, 0x6000, 0, 1)
	p.Put32(0x6000, 2)
	checkCall(t, p, 0, 98, 0x6000, 129, 1)
	checkCall(t, p, -11, 98, 0x6000, 4, 0, 1, 0x6004, 1)
	checkCall(t, p, 1, 98, 0x6000, 4, 0, 1, 0x6004, 2)
	checkCall(t, p, 0, 98, 0x6000, 1, 1)
	checkCall(t, p, 1, 98, 0x6004, 1, 1)
	checkCall(t, q, 0, 98, 0x6000, 0, 1)
	checkCall(t, p, -22, 98, 0x6001, 0, 0)
	checkCall(t, p, -14, 98, 0x9000, 0, 0)
	checkCall(t, p, -110, 98, 0x6000, 0, 2, 0x1800)
	checkCall(t, p, -22, 98, 0x6000, 9, 2, 0, 0, 0)
	q.words(0x1000, 2, 0x6000, 2, 0, 0x6004, 2)
	checkBlocked(t, q, 449, 0x1000, 2)
	checkCall(t, p, 1, 454, 0x6004, 1, 1, 2)
	checkCall(t, q, 1, 449, 0x1000, 2)
	checkBlocked(t, q, 455, 0x6000, 2, 2, 2)
	checkCall(t, p, 0, 454, 0x6000, 1, 1, 2)
	p.words(0x1000, 2, 0x6000, 2, 0, 0x6004, 2)
	checkCall(t, p, 1, 456, 0x1000, 0, 0, 1)
	checkCall(t, p, 1, 98, 0x6000, 5, 1, 1, 0x6004, 0x10001000)
	checkCall(t, q, 0, 455, 0x6000, 2, 2, 2)
	if p.Uint64(0x6004) != 1 {
		t.Fatal("FUTEX_WAKE_OP failed")
	}
}

func TestRobustAndPIFutex(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	q.Space.Release()
	q.Space = p.Space
	checkCall(t, p, 0, 98, 0x1200, 6)
	checkCall(t, p, -35, 98, 0x1200, 6)
	checkCall(t, q, -11, 98, 0x1200, 8)
	checkBlocked(t, q, 98, 0x1200, 13)
	checkCall(t, p, 0, 98, 0x1200, 7)
	checkCall(t, q, 0, 98, 0x1200, 13)
	checkCall(t, q, 0, 98, 0x1200, 7)
	checkCall(t, q, -22, 99, 0x1400, 23)
	checkCall(t, q, 0, 99, 0x1400, 24)
	checkCall(t, p, 0, 100, 2, 0x1800, 0x1808)
	if p.Uint64(0x1800) != 0x1400 || p.Uint64(0x1808) != 24 {
		t.Fatal("robust list addresses")
	}
	q.words(0x1400, 0x1500, 8, 0x1600)
	q.words(0x1500, 0x1400, 0x80000002)
	q.Put32(0x1608, 2)
	checkBlocked(t, p, 98, 0x1508, 0, 0x80000002)
	q.exit(0, 0, nil)
	checkCall(t, p, 0, 98, 0x1508, 0, 0x80000002)
	if p.Uint64(0x1508) != 0xc0000000 || p.Uint64(0x1608) != 0x40000000 {
		t.Fatal("exited owner survived")
	}
}

func TestFutexPriorityInheritance(t *testing.T) {
	p := notificationTask(t)
	q, r := ipcPeer(p), ipcPeer(p)
	for _, peer := range []*task{q, r} {
		peer.Space.Release()
		peer.Space = p.Space
	}
	p.Nice, q.Nice, r.Nice = 10, 5, -10
	checkCall(t, p, 0, 98, 0x1200, 6)
	checkCall(t, q, 0, 98, 0x1204, 6)
	checkBlocked(t, q, 98, 0x1200, 6)
	checkCall(t, p, -35, 98, 0x1204, 6)
	checkBlocked(t, r, 98, 0x1204, 6)
	if p.effectiveNice() != -10 || q.effectiveNice() != -10 || p.Nice != 10 {
		t.Fatal("priority did not propagate")
	}
	r.interruptWait(false)
	if p.effectiveNice() != 5 || q.effectiveNice() != 5 {
		t.Fatal("interrupted donor retained")
	}
	checkCall(t, p, 0, 98, 0x1200, 7)
	checkCall(t, q, 0, 98, 0x1200, 6)
	if p.effectiveNice() != 10 {
		t.Fatal("priority retained after handoff")
	}
}

func TestFileLockConversion(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	if p.open("/tmp/lock", 0x42, 0600) != 0 || q.open("/tmp/lock", 2, 0) != 0 {
		t.Fatal("open")
	}
	checkCall(t, p, 0, 32, 0, 1)
	checkCall(t, q, 0, 32, 0, 1)
	checkBlocked(t, p, 32, 0, 2)
	checkCall(t, q, 0, 32, 0, 2)
	checkCall(t, q, 0, 32, 0, 12)
	checkCall(t, p, 0, 32, 0, 2)
	p.words(0x1000, 1, 10, 20, 0)
	q.words(0x1000, 1, 0, 0, 0)
	checkCall(t, p, 0, 25, 0, 6, 0x1000)
	checkCall(t, q, -11, 25, 0, 6, 0x1000)
	checkBlocked(t, q, 25, 0, 7, 0x1000)
	checkCall(t, q, 0, 25, 0, 5, 0x1000)
	if q.Uint64(0x1008) != 10 || q.Uint64(0x1010) != 20 || q.Uint64(0x1018) != 1 {
		t.Fatal("F_GETLK range or PID")
	}
	p.words(0x1000, 2, 15, 5, 0)
	checkCall(t, p, 0, 25, 0, 6, 0x1000)
	q.words(0x1000, 1, 15, 5, 0)
	checkCall(t, q, 0, 25, 0, 37, 0x1000)
	p.words(0x1000, 1, 15, 5, 0)
	checkCall(t, p, -11, 25, 0, 6, 0x1000)
	checkCall(t, q, 1, 23, 0)
	checkCall(t, q, 0, 57, 0)
	checkCall(t, p, -11, 25, 0, 6, 0x1000)
	checkCall(t, q, 0, 57, 1)
	checkCall(t, p, 0, 25, 0, 6, 0x1000)
}

func TestNamedPipe(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	p.Write(0x1000, []byte("/tmp/fifo\x00"))
	checkCall(t, p, 0, 33, 0xffffff9c, 0x1000, 010666)
	checkCall(t, p, -17, 33, 0xffffff9c, 0x1000, 010666)
	checkCall(t, p, -6, 56, 0xffffff9c, 0x1000, nonblock|1)
	checkBlocked(t, p, 56, 0xffffff9c, 0x1000, 0)
	if q.open("/tmp/fifo", 1, 0) != 0 {
		t.Fatal("open writer")
	}
	q.Put64(0x1200, 42)
	checkCall(t, q, 8, 64, 0, 0x1200, 8)
	checkCall(t, q, 0, 57, 0)
	checkCall(t, p, 0, 56, 0xffffff9c, 0x1000, 0)
	if p.ready(0, 1) != 17 {
		t.Fatal("missing readable hangup")
	}
	checkCall(t, p, 8, 63, 0, 0x1200, 8)
	if p.Uint64(0x1200) != 42 {
		t.Fatal("pipe contents")
	}
	checkCall(t, p, 0, 63, 0, 0x1200, 8)
	if q.open("/tmp/fifo", 1, 0) != 0 {
		t.Fatal("reopen writer")
	}
	checkCall(t, p, 0, 57, 0)
	checkCall(t, q, -32, 64, 0, 0x1200, 8)
	checkCall(t, q, 0, 57, 0)
	if len(p.fifos) != 0 {
		t.Fatal("leaked FIFO")
	}
	checkCall(t, p, 0, 56, 0xffffff9c, 0x1000, nonblock)
	if p.ready(0, 1) != 0 {
		t.Fatal("premature hangup")
	}
	checkCall(t, p, 0, 63, 0, 0x1200, 8)
}

func TestLocksOnPassedDescriptor(t *testing.T) {
	p := notificationTask(t)
	if p.open("/tmp/lock", 0x42, 0600) != 0 || p.open("/tmp/lock", 2, 0) != 1 {
		t.Fatal("open")
	}
	p.words(0x1000, 1, 0, 0, 0)
	checkCall(t, p, 0, 32, 0, 2)
	checkCall(t, p, 0, 25, 0, 37, 0x1000)
	f := p.fds[0]
	f.refs++
	checkCall(t, p, 0, 57, 0)
	checkCall(t, p, -11, 32, 1, 6)
	checkCall(t, p, -11, 25, 1, 37, 0x1000)
	releaseRights([]*file{f})
	checkCall(t, p, 0, 32, 1, 6)
	checkCall(t, p, 0, 25, 1, 37, 0x1000)
}

func restoreIPC(t *testing.T, p *task) *Kernel {
	t.Helper()
	for _, q := range p.tasks {
		q.Stopped = true
	}
	shared := shm.New(p.FS)
	defer shared.Close()
	img, err := p.Snapshot(t.Context(), shared, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReadImage(img, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := vfs.Restore(state.FS)
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(t.Context(), fs, Options{Platform: p.Platform, Interpret: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	if err = k.Restore(state); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	t.Cleanup(k.mu.Unlock)
	return k
}

func TestSyncSnapshot(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 0x21, ^uint64(0))
	p.Put32(0x6000, 1)
	q := ipcPeer(p)
	p.open("/tmp/x", 0x42, 0600)
	q.open("/tmp/x", 2, 0)
	p.words(0x1100, 1, 0, 0, 0)
	checkCall(t, p, 0, 32, 0, 2)
	checkCall(t, p, 0, 25, 0, 37, 0x1100)
	p.Write(0x1000, []byte("/tmp/fifo\x00"))
	checkCall(t, p, 0, 33, 0xffffff9c, 0x1000, 010666)
	checkBlocked(t, p, 56, 0xffffff9c, 0x1000, 0)
	q.words(0x1200, 60, 0)
	checkBlocked(t, q, 98, 0x6000, 0, 1, 0x1200)
	k := restoreIPC(t, p)
	a, b := k.tasks[1], k.tasks[2]
	if b.Until.Before(time.Now()) {
		t.Fatal("lost futex deadline")
	}
	if b.open("/tmp/fifo", 1, 0) != 1 {
		t.Fatal("pending FIFO lost")
	}
	checkCall(t, a, 1, 56, 0xffffff9c, 0x1000, 0)
	checkCall(t, a, 1, 98, 0x6000, 1, 1)
	checkCall(t, b, 0, 98, 0x6000, 0, 1, 0x1200)
	b.words(0x1100, 1, 0, 0, 0)
	checkCall(t, b, -11, 32, 0, 6)
	checkCall(t, b, -11, 25, 0, 6, 0x1100)
}

func TestFutexValidationOrder(t *testing.T) {
	p := notificationTask(t)
	const addr, invalid, vector = 0x1200, 0x1300, 0x1400
	p.words(invalid, 0, 1_000_000_000)
	for _, op := range []uint64{0, 6, 9, 11, 13} {
		checkCall(t, p, -22, 98, addr, op, 1, invalid, addr+4, 1)
		checkCall(t, p, -14, 98, addr, op, 1, 0x9000, addr+4, 1)
	}
	checkCall(t, p, -11, 98, addr, 0, 1, 0x1500)
	checkCall(t, p, -22, 455, addr, 1, 1, 2, invalid, 1)
	checkCall(t, p, -22, 455, addr, 1, 1, 2, 0x9000, ^uint64(0))
	checkCall(t, p, -11, 455, addr, 1, 1, 2, 0, ^uint64(0))
	p.words(vector, 1, addr, 2, 0, addr+4, 1<<32|2)
	checkCall(t, p, -22, 449, vector, 2)
	checkCall(t, p, -22, 449, vector, 1, 0, invalid, 1)
	checkCall(t, p, -11, 449, vector, 1<<32|1, 1<<32)
	if !p.Until.IsZero() || len(p.Futexes) != 0 || p.Uint64(addr) != 0 {
		t.Fatal("invalid wait installed a timer, waiter or owner")
	}
}

func TestFutexRobustUnlock(t *testing.T) {
	p := notificationTask(t)
	const addr, pending = 0x1200, 0x1300
	p.Put64(pending, ^uint64(0))
	p.Put32(addr, 1)
	checkCall(t, p, -22, 98, addr, 10|512, 1, 0, pending, 0)
	if p.Uint64(addr) != 1 || p.Uint64(pending) != ^uint64(0) {
		t.Fatal("invalid mask modified the lock")
	}
	checkCall(t, p, 0, 98, addr, 1|512|1024, 1, 0, pending)
	if p.Uint64(addr) != 0 || p.Uint64(pending) != 0xffffffff00000000 {
		t.Fatal("wrong pending pointer size")
	}
	checkCall(t, p, 0, 98, addr, 6)
	checkCall(t, p, 0, 98, addr, 7|512, 1, 0, pending)
	if p.Uint64(addr) != 0 || p.Uint64(pending) != 0 {
		t.Fatal("PI unlock did not clear the pending operation")
	}
	p.Put32(addr, 1)
	checkCall(t, p, -14, 98, addr, 1|512, 1, 0, 0)
	if p.Uint64(addr) != 0 {
		t.Fatal("unlock must precede the pending pointer store")
	}
	checkCall(t, p, -38, 98, addr, 0|512, 1)
	q := ipcPeer(p)
	q.Space.Release()
	q.Space = p.Space
	checkBlocked(t, q, 98, addr, 128, 0)
	checkCall(t, p, 0, 454, addr, 1, 0, 130)
	checkCall(t, p, 1, 98, addr, 129, 0)
	checkCall(t, q, 0, 98, addr, 128, 0)
}
