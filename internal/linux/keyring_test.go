package linux

import (
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestKeyring(t *testing.T) {
	p := notificationTask(t)
	const process, thread = 0xfffffffe, 0xffffffff
	p.Write(0x1000, []byte("user\x00"))
	p.Write(0x1100, []byte("label\x00"))
	p.Write(0x1200, []byte("data"))
	checkCall(t, p, -126, 219, 0, process, 0)
	checkCall(t, p, 1, 219, 0, process, 1)
	checkCall(t, p, 2, 217, 0x1000, 0x1100, 0x1200, 4, process)
	checkCall(t, p, 2, 219, 0, 2, 0)
	checkCall(t, p, 2, 218, 0x1000, 0x1100, 0, 0)
	checkCall(t, p, 2, 219, 10, process, 0x1000, 0x1100, 0)
	checkCall(t, p, 4, 219, 11, 2, 0, 0)
	checkCall(t, p, 4, 219, 11, 2, 0x1300, 2)
	if p.Uint64(0x1300) != 0 {
		t.Fatal("short read modified payload buffer")
	}
	checkCall(t, p, 0, 219, 2, 2, 0x1201, 3)
	checkCall(t, p, 3, 219, 11, 2, 0x1300, 8)
	if p.Uint64(0x1300) != 0x617461 {
		t.Fatal("updated payload")
	}
	checkCall(t, p, 0, 219, 8, 2, thread)
	checkCall(t, p, 4, 219, 11, thread, 0x1400, 4)
	if p.Uint64(0x1400) != 2 {
		t.Fatal("keyring serial")
	}
	checkCall(t, p, -35, 219, 8, process, process)
	checkCall(t, p, 0, 219, 9, 2, process)
	checkCall(t, p, -126, 219, 10, process, 0x1000, 0x1100)
	checkCall(t, p, 0, 219, 15, 2, 10)
	p.started = p.started.Add(-11 * time.Second)
	checkCall(t, p, -127, 219, 11, 2, 0, 0)
	checkCall(t, p, 0, 219, 7, thread)
	checkCall(t, p, 0, 219, 11, thread, 0, 0)
}

func TestMemoryAndKeyringSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.Stopped = true
	p.Write(0x1000, []byte("user\x00"))
	p.Write(0x1100, []byte("label\x00"))
	p.Put64(0x1200, 1)
	checkCall(t, p, 2, 217, 0x1000, 0x1100, 0x1200, 8, 0xfffffffd)
	checkCall(t, p, 0, 235, 0x1000, memory.PageSize, 2, 0x1200, 64)
	checkCall(t, p, 0, 230, 7)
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
	k := socketTask(t, nil).Kernel
	if err = k.Restore(state); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	r := k.tasks[p.ID]
	checkCall(t, r, 2, 218, 0x1000, 0x1100, 0, 0)
	checkCall(t, r, 8, 219, 11, 2, 0x1300, 8)
	if r.Uint64(0x1300) != 1 || !r.Locked[0x1000] || r.LockFuture != 7 || r.NUMA[0x1000] != 2|nodeZero {
		t.Fatal("snapshot lost keyring or memory metadata")
	}
}
