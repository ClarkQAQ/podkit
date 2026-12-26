package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDup3ValidationPreservesTarget(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 19, 0, nonblock)
	checkCall(t, p, 1, 19, 1, cloexec)
	checkCall(t, p, -22, 24, 0, 1, nonblock)
	checkCall(t, p, -22, 24, ^uint64(0), ^uint64(0), 0)
	checkCall(t, p, 1, 25, 1, 1)
	checkCall(t, p, 8, 63, 1, 0x1000, 8)
	checkCall(t, p, 1, 24, 0, 1, 0)
	checkCall(t, p, 0, 25, 1, 1)
	checkCall(t, p, -11, 63, 1, 0x1000, 8)
}

func TestPollArgumentValidation(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1100, 0x1200, 7)
	checkCall(t, p, -22, 72, ^uint64(0), 0, 0, 0, 0x1000)
	checkCall(t, p, -14, 72, 0, 0, 0, 0, 0x5000)
	checkCall(t, p, -14, 72, 0, 0, 0, 0, 0x1000, 0x5000)
	checkCall(t, p, -22, 72, 0, 0, 0, 0, 0x1000, 0x1100)
	checkCall(t, p, -14, 73, 0, 0, 0x5000)
	checkCall(t, p, -22, 73, 0, 0, 0x1000, 0x1200, 7)
	checkCall(t, p, -14, 73, 0, 0, 0x1000, 0x5000, 8)
	checkCall(t, p, -22, 73, 0, p.limit(7)[0]+1, 0x1000)
	p.Put64(0x1008, 1_000_000_000)
	checkCall(t, p, -22, 73, 0, 0, 0x1000)
	p.Put64(0x1008, 0)
	p.Put64(0x1108, 8)
	checkCall(t, p, 0, 72, 0, 0, 0, 0, 0x1000, 0x1100)
	checkCall(t, p, 0, 73, 0, 0, 0x1000, 0x1200, 8)
}

func TestIOPriorityHints(t *testing.T) {
	p := notificationTask(t)
	const hinted = 2<<13 | 8
	checkCall(t, p, 0, 30, 1, 0, hinted)
	checkCall(t, p, hinted, 31, 1, 0)
	checkCall(t, p, -22, 30, 1, 0, 1)
	checkCall(t, p, -1, 30, 1, 0, 1<<13)
	checkCall(t, p, hinted, 31, 1, 0)
	p.EffectiveCaps = 1 << capSysNice
	checkCall(t, p, 0, 30, 1, 0, 1<<13)
	checkCall(t, p, 1<<13, 31, 1, 0)
}

func TestSpliceValidationOrder(t *testing.T) {
	p := notificationTask(t)
	if fd := p.open("/tmp/regular", 0x42, 0600); fd != 0 {
		t.Fatal(fd)
	}
	checkCall(t, p, 0, 75, 0, 0, 0, 0)
	checkCall(t, p, -22, 75, 1, 0, 0, 16)
	checkCall(t, p, 0, 76, 1, 0, 1, 0, 0, 16)
	checkCall(t, p, -22, 76, 1, 0, 1, 0, 1, 16)
	checkCall(t, p, -22, 77, 1, 1, 0, 16)
	checkCall(t, p, 0, 77, 1, 1, 0, 0)
	checkCall(t, p, -9, 77, 1, 1, 1, 0)
}

func TestSyncDoesNotExposeWritebackErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "disk.ugfs")
	p := notificationTask(t)
	if err := p.FS.Persist(file, ""); err != nil {
		t.Fatal(err)
	}
	if fd := p.open("/tmp/dirty", 0x42, 0600); fd != 0 {
		t.Fatal(fd)
	}
	// Force a writeback failure without touching any non-test disk.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file)
	if got := p.syscall(267, [6]uint64{}); got >= 0 {
		t.Fatalf("syncfs did not report failure: %d", got)
	}
	checkCall(t, p, 0, 81)
}
