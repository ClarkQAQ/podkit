package linux

import (
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func notificationTask(t *testing.T) *task {
	t.Helper()
	p := socketTask(t, nil)
	p.ID, p.Group = 1, 1
	p.tasks[p.ID] = p
	return p
}

func checkCall(t *testing.T, p *task, want int64, num uint64, args ...uint64) {
	t.Helper()
	p.waiting = false
	var regs [6]uint64
	copy(regs[:], args)
	if got := p.syscall(num, regs); got != want || p.waiting {
		t.Fatalf("syscall %d %x: got %d waiting=%t, want %d", num, args, got, p.waiting, want)
	}
}

func TestTimerFD(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -22, 85, 2, 0)
	checkCall(t, p, -22, 85, 1, 4)
	checkCall(t, p, 0, 85, 1, nonblock|cloexec)
	checkCall(t, p, 1, 25, 0, 1)
	checkCall(t, p, -11, 63, 0, 0x1100, 8)
	checkCall(t, p, -22, 63, 0, 0x1100, 7)
	checkCall(t, p, -29, 67, 0, 0x1100, 8)
	checkCall(t, p, -14, 86, 0, 0, 0)
	checkCall(t, p, -14, 87, 0, 0)
	checkCall(t, p, -9, 87, 1, 0x1100)
	p.words(0x1000, 0, 0, 0, 1e9)
	checkCall(t, p, -22, 86, 0, 0, 0x1000)
	checkCall(t, p, 1, 20, 0)
	p.words(0x1200, 1<<31|1, 0xfeed)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1200)
	checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)

	p.started = time.Now().Add(-35 * time.Second)
	p.words(0x1000, 10, 0, 1, 0)
	checkCall(t, p, 0, 86, 0, 1, 0x1000)
	checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
	if p.Uint64(0x1300) != 1 || p.Uint64(0x1308) != 0xfeed {
		t.Fatal("unexpected epoll event")
	}
	checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)
	checkCall(t, p, 0, 87, 0, 0x1100)
	if left := p.duration(0x1110); left <= 0 || left > 6*time.Second || p.duration(0x1100) != 10*time.Second {
		t.Fatalf("periodic timer remaining %v", left)
	}
	checkCall(t, p, 8, 63, 0, 0x1100, 16)
	if p.Uint64(0x1100) != 4 || p.ready(0, 5) != 0 {
		t.Fatal("missed periodic expirations or stale readiness")
	}
	p.words(0x1000, 0, 0, 0, 1)
	checkCall(t, p, 0, 86, 0, 1, 0x1000, 0x1000)
	if p.duration(0x1000) != 10*time.Second {
		t.Fatal("previous timer interval lost")
	}
	checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
	checkCall(t, p, 8, 63, 0, 0x1100, 8)
	if p.Uint64(0x1100) != 1 {
		t.Fatal("one-shot expiration count")
	}
	checkCall(t, p, -11, 63, 0, 0x1100, 8)
	checkCall(t, p, 0, 25, 0, 4, 0)
	if got := p.syscall(63, [6]uint64{0, 0x1100, 8}); got != 0 || !p.waiting {
		t.Fatal("blocking timer read did not wait")
	}
}

func TestTimerFDWaiters(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 85, 1, 0)
	checkCall(t, p, 1, 20)
	p.words(0x1100, 1, 42)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1100)
	reader, setter := ipcPeer(p), ipcPeer(p)
	reader.fds, setter.fds = p.fds, p.fds
	wait := func() {
		t.Helper()
		checkBlocked(t, p, 22, 1, 0x1200, 1, 120000)
		checkBlocked(t, reader, 63, 0, 0x1200, 8)
		p.finishTurn(false, time.Now())
		reader.finishTurn(false, time.Now())
		if p.canRun() || reader.canRun() {
			t.Fatal("timer wait remained runnable")
		}
	}
	wait()
	timeout := p.Until
	for _, seconds := range []uint64{60, 30, 0} {
		setter.words(0x1000, 0, 0, seconds, 0)
		checkCall(t, setter, 0, 86, 0, 0, 0x1000)
		if !p.canRun() || !reader.canRun() {
			t.Fatal("timerfd_settime missed a waiter")
		}
		wait()
		deadline := p.started.Add(p.fds[0].timer.Deadline)
		if seconds == 0 {
			deadline = time.Time{}
		}
		if reader.retry != deadline || p.Until != timeout || p.retry != earlier(timeout, deadline) {
			t.Fatalf("timerfd_settime(%d) left stale deadlines", seconds)
		}
	}
}

func TestTimerFDEdgeWaitSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.started = time.Now().Add(-5 * time.Second)
	checkCall(t, p, 0, 85, 1, 0)
	p.words(0x1000, 60, 0, 1, 0)
	checkCall(t, p, 0, 86, 0, 1, 0x1000)
	checkCall(t, p, 1, 20)
	p.words(0x1100, 1<<31|1, 42)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1100)
	checkCall(t, p, 1, 22, 1, 0x1200, 1, 0)
	checkBlocked(t, p, 22, 1, 0x1200, 1, ^uint64(0))

	k := restoreIPC(t, p)
	q := k.tasks[p.ID]
	q.Stopped = false
	defer func() { q.Stopped = true }()
	checkBlocked(t, q, 22, 1, 0x1200, 1, ^uint64(0))
	q.finishTurn(false, time.Now())
	if !q.retry.IsZero() || q.canRun() {
		t.Fatal("undrained edge scheduled a retry on a past deadline")
	}
	reader := ipcPeer(q)
	reader.fds = q.fds
	checkCall(t, reader, 8, 63, 0, 0x1200, 8)
	if !q.canRun() {
		t.Fatal("draining the timer did not wake epoll")
	}
	checkBlocked(t, q, 22, 1, 0x1200, 1, ^uint64(0))
	q.finishTurn(true, time.Now())
	if q.retry != k.started.Add(61*time.Second) || q.canRun() {
		t.Fatal("epoll failed to schedule the next period")
	}
	k.started = k.started.Add(-time.Minute)
	checkCall(t, q, 1, 22, 1, 0x1200, 1, 0)
}

func TestRealTimer(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -22, 102, 3, 0x1000)
	checkCall(t, p, -14, 102, 0, 0)
	checkCall(t, p, -14, 103, 0, 0x9000)
	p.words(0x1000, 0, 1e6, 1, 0)
	checkCall(t, p, -22, 103, 0, 0x1000)
	p.words(0x1000, 0, 0, 1, ^uint64(0))
	checkCall(t, p, -22, 103, 0, 0x1000)

	p.words(0x1000, 10, 250000, 5, 500000)
	checkCall(t, p, 0, 103, 0, 0x1000)
	checkCall(t, p, 0, 102, 0, 0x1100)
	left := p.Uint64(0x1110)*1e6 + p.Uint64(0x1118)
	if p.Uint64(0x1100) != 10 || p.Uint64(0x1108) != 250000 || left == 0 || left > 5500000 {
		t.Fatal("unexpected itimerval")
	}
	const interval = 10*time.Second + 250*time.Millisecond
	first := p.Timers.Interval[0].Deadline
	p.started = time.Now().Add(-first - 2*interval - time.Second)
	p.checkTimers()
	info := p.dequeueSignal(14)
	if info.Code != 128 || p.Pending != 0 || p.Timers.Interval[0].Deadline != first+3*interval {
		t.Fatal("missed periods should send one SIGALRM and preserve the timer phase")
	}

	p.words(0x1000, 0, 0, 5, 0)
	checkCall(t, p, 0, 103, 0, 0x1000, 0x1000)
	if p.Uint64(0x1000) != 10 || p.Uint64(0x1008) != 250000 {
		t.Fatal("lost previous timer interval")
	}
	p.started = p.started.Add(-6 * time.Second)
	p.checkTimers()
	if p.Pending != 1<<13 || p.Timers.Interval[0].Deadline != 0 {
		t.Fatal("one-shot timer did not expire")
	}
}

func TestRealTimerSharing(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret = true
	p.Stopped = true
	p.next = p.ID
	checkCall(t, p, 2, 220, 0x10000|0x800|0x100) // CLONE_THREAD | CLONE_SIGHAND | CLONE_VM
	p.words(0x1000, 1, 0, 30, 0)
	checkCall(t, p.tasks[2], 0, 103, 0, 0x1000)
	checkCall(t, p, 3, 220, 17) // fork
	if p.Timers == nil || p.Timers != p.tasks[2].Timers || p.tasks[3].Timers != nil {
		t.Fatal("ITIMER_REAL must be shared by threads and cleared on fork")
	}
	p.Mask = 1 << 13
	p.tasks[2].Stopped = false
	p.started = p.started.Add(-31 * time.Second)
	p.checkTimers()
	p.tasks[2].Stopped = true
	if p.Pending != 0 || p.tasks[2].Pending != 1<<13 {
		t.Fatal("SIGALRM did not reach the unmasked thread")
	}
	checkCall(t, p, 0, 103, 0, 0)
	if p.tasks[2].Timers.Interval[0].Deadline != 0 || p.tasks[2].Timers.Interval[0].Interval != 0 {
		t.Fatal("timer still armed after disarming from another thread")
	}
}

func TestSignalFD(t *testing.T) {
	p := notificationTask(t)
	sender := &task{Kernel: p.Kernel, taskState: taskState{Group: 55, UID: 501}}
	const create = 0xffffffff
	const mask = 1<<9 | 1<<11 | 1<<16 | 1<<33
	p.Put64(0x1000, mask)
	checkCall(t, p, 0, 135, 0, 0x1000, 0, 8)
	checkCall(t, p, -22, 74, create, 0x1000, 4, 0)
	checkCall(t, p, -14, 74, create, 0, 8, 0)
	p.Put64(0x1000, 1<<9)
	checkCall(t, p, 0, 74, create, 0x1000, 8, nonblock|cloexec)
	checkCall(t, sender, 0, 130, 1, 12)
	checkCall(t, p, -11, 63, 0, 0x1100, 128)
	p.Put64(0x1000, mask)
	checkCall(t, p, 0, 74, 0, 0x1000, 8, 0)
	checkCall(t, p, 1, 25, 0, 1)
	checkCall(t, sender, 0, 129, 1, 10)
	checkCall(t, p, 0, 129, 1, 10)
	checkCall(t, p, -22, 63, 0, 0x1100, 127)
	if p.ready(0, 5) != 1 {
		t.Fatal("unread signals not ready")
	}
	checkCall(t, p, 256, 63, 0, 0x1100, 512)
	if p.Uint64(0x1100) != 10 || p.Uint64(0x1108) != 55<<32 || p.Uint64(0x1110) != 501 ||
		p.Uint64(0x1180) != 12 || p.Uint64(0x1188) != 55<<32|0xfffffffa || p.Pending != 0 {
		t.Fatal("coalescing, signal order or sender information")
	}
	checkCall(t, p, -11, 63, 0, 0x1100, 128)
	checkCall(t, sender, 0, 129, 1, 34)
	checkCall(t, p, 0, 129, 1, 34)
	checkCall(t, p, 256, 63, 0, 0x1100, 256)
	if p.Uint64(0x1108) != 55<<32 || p.Uint64(0x1188) != 1<<32 {
		t.Fatal("real-time signal queue order")
	}
	child := &task{Kernel: p.Kernel, taskState: taskState{ID: 42, Group: 42, Parent: 1}}
	child.exit(7, 0, nil)
	checkCall(t, p, 128, 63, 0, 0x1100, 128)
	if p.Uint64(0x1100) != 17 || p.Uint64(0x1108) != 42<<32|1 || p.Uint64(0x1128) != 7 {
		t.Fatal("SIGCHLD exit status")
	}
}

func TestNotificationSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.Stopped = true
	p.started = time.Now().Add(-time.Hour)
	checkCall(t, p, 0, 85, 7, nonblock)
	p.words(0x1000, 0, 0, 60, 0)
	checkCall(t, p, 0, 86, 0, 0, 0x1000)
	checkCall(t, p, 0, 103, 0, 0x1000)
	p.tasks[2] = &task{Kernel: p.Kernel, Space: p.Space, taskState: taskState{ID: 2, Group: p.Group, Stopped: true, Timers: p.Timers}}
	checkCall(t, p, 1, 23, 0)
	p.Mask = 1 << 9
	p.Put64(0x1000, p.Mask)
	checkCall(t, p, 2, 74, 0xffffffff, 0x1000, 8, nonblock)
	p.queueSignal(10, signalInfo{PID: 42})
	checkCall(t, p, 3, 20, 0)
	p.words(0x1200, 1, 0xfeed)
	checkCall(t, p, 0, 21, 3, 1, 2, 0x1200)
	shared := shm.New(p.FS)
	defer shared.Close()
	image, err := p.Snapshot(t.Context(), shared, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReadImage(image, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := vfs.Restore(state.FS)
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(t.Context(), fs, Options{Interpret: true})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if err := k.Restore(state); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	r := k.tasks[p.ID]
	checkCall(t, r, 1, 22, 3, 0x1300, 1, 0)
	checkCall(t, r, 128, 63, 2, 0x1100, 128)
	if r.Uint64(0x1108) != 42<<32 || r.Uint64(0x1308) != 0xfeed {
		t.Fatal("pending sender or epoll watch lost")
	}
	checkCall(t, r, 0, 87, 1, 0x1100)
	if left := r.duration(0x1110); left <= 0 || left > time.Minute {
		t.Fatalf("restored timer remaining %v", left)
	}
	k.started = k.started.Add(-time.Minute)
	if r.Timers == nil || r.Timers != k.tasks[2].Timers {
		t.Fatal("lost shared ITIMER_REAL on restore")
	}
	r.checkTimers()
	if r.Pending != 1<<13 {
		t.Fatal("restored ITIMER_REAL did not fire")
	}
	checkCall(t, r, 8, 63, 1, 0x1100, 8)
	checkCall(t, r, -11, 63, 0, 0x1100, 8)
}
