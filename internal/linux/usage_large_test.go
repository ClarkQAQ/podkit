//go:build podkit_large

package linux

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// Run with go test -tags=podkit_large -count=1 -v -run '^TestLargeResident' ./internal/linux
// These tests touch up to 1 GiB of guest pages plus emulator and test overhead.
const (
	largeMiB  = 1 << 20
	largeBase = 0x10000000
)

func largeTask(t *testing.T) *task {
	t.Helper()
	k, err := New(t.Context(), vfs.New(), Options{CPUs: 2, MemoryMiB: 1024, ResidentMemoryBytes: 1024 * largeMiB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	p := &task{
		Kernel: k, Space: memory.New(k.MemoryMiB), ctx: t.Context(),
		fds: map[int]*file{}, clo: map[int]bool{},
		taskState: taskState{ID: 1, Group: 1, Dir: "/"},
	}
	p.Admit = k.admitPages
	k.tasks[p.ID] = p
	return p
}

func checkLargeUsage(t *testing.T, label string, u Usage, mib int64, tasks int) {
	t.Helper()
	t.Logf("%s: %d MiB, %d tasks", label, u.MemoryBytes/largeMiB, u.Tasks)
	if u.MemoryLimitBytes != 1<<30 || u.MemoryBytes != mib*largeMiB || u.Tasks != tasks {
		t.Fatalf("%s: %+v", label, u)
	}
}

func largePrivateMap(t *testing.T, p *task, mib uint64) {
	t.Helper()
	const privateAnonymous = 2 | 32
	if got := p.mmap(largeBase, mib*largeMiB, memory.Read|memory.Write, privateAnonymous, 0, 0); got != largeBase {
		t.Fatalf("mmap: %d", got)
	}
}

func fillLargeRange(t *testing.T, p *task, block []byte, mib int) {
	t.Helper()
	for j := range mib {
		if !p.Space.Write(largeBase+uint64(j)*largeMiB, block) {
			t.Fatalf("task %d failed at %d MiB", p.ID, j)
		}
	}
}

func TestLargeResidentSharedPages(t *testing.T) {
	p := largeTask(t)
	k := p.Kernel
	checkLargeUsage(t, "baseline", k.Usage(), 0, 1)
	largePrivateMap(t, p, 100)
	fillLargeRange(t, p, bytes.Repeat([]byte{0x42}, largeMiB), 100)
	checkLargeUsage(t, "parent", k.Usage(), 100, 1)
	if !p.PrepareFork() {
		t.Fatal("prepare fork")
	}
	q := ipcPeer(p)
	checkLargeUsage(t, "fork", k.Usage(), 100, 2)
	block := bytes.Repeat([]byte{0x59}, largeMiB)
	fillLargeRange(t, q, block, 20)
	if p.Uint64(largeBase) != 0x4242424242424242 || q.Uint64(largeBase) != 0x5959595959595959 {
		t.Fatal("COW isolation")
	}
	checkLargeUsage(t, "20 MiB COW", k.Usage(), 120, 2)
	const path = "/dev/shm/large"
	h, err := k.FS.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	for j := range 200 {
		if n, err := h.WriteAt(block, int64(j)*largeMiB); err != nil || n != largeMiB {
			t.Fatalf("memory file: %d, %v", n, err)
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	checkLargeUsage(t, "unmapped memory file", k.Usage(), 320, 2)
	for _, proc := range []*task{p, q} {
		desc, err := k.FS.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		proc.fds[3] = &file{node: desc, flags: 2, refs: 1}
		for _, at := range []uint64{0x30000000, 0x50000000} {
			if result := proc.mmap(at, 200*largeMiB, memory.Read|memory.Write, 1, 3, 0); result != int64(at) {
				t.Fatalf("shared mmap: %d", result)
			}
			checkLargeUsage(t, "shared alias", k.Usage(), 320, 2)
		}
	}
	if !q.Put32(0x30000000, 1234) || uint32(p.Uint64(0x50000000)) != 1234 {
		t.Fatal("shared alias contents")
	}
	if err := k.FS.Remove(path, false); err != nil {
		t.Fatal(err)
	}
	checkLargeUsage(t, "unlinked with live mappings", k.Usage(), 320, 2)
	q.exit(0, 0, nil)
	checkLargeUsage(t, "child released", k.Usage(), 300, 1)
	p.exit(0, 0, nil)
	checkLargeUsage(t, "all released", k.Usage(), 0, 0)
}

func TestLargeResidentConcurrentLimit(t *testing.T) {
	p := largeTask(t)
	k := p.Kernel
	q := ipcPeer(p)
	largePrivateMap(t, p, 700)
	largePrivateMap(t, q, 700)
	checkLargeUsage(t, "two untouched 700 MiB private ranges", k.Usage(), 0, 2)
	type outcome struct {
		proc    *task
		wrote   int
		refused bool
	}
	ready := make(chan struct{}, 2)
	resume := make(chan struct{})
	results := make(chan outcome, 2)
	block := bytes.Repeat([]byte{0x67}, largeMiB)
	for _, c := range []*task{p, q} {
		go func() {
			for j := range 700 {
				if j == 512 {
					ready <- struct{}{}
					<-resume
				}
				// Guest allocations take the scheduler lock. Release it between
				// batches so both writers contend for the same final page.
				k.mu.Lock()
				ok := c.Space.Write(largeBase+uint64(j)*largeMiB, block)
				if !ok {
					failed := c.MemoryFault && c.memoryFailure() && c.Exited && errors.Is(c.failure, ErrMemoryLimit)
					k.mu.Unlock()
					if j < 512 {
						ready <- struct{}{}
					}
					results <- outcome{c, j, failed}
					return
				}
				k.mu.Unlock()
			}
			results <- outcome{c, 700, false}
		}()
	}
	<-ready
	<-ready
	peak := k.Usage()
	close(resume)
	var survivor *task
	var denied int
	for range 2 {
		r := <-results
		t.Logf("task %d wrote %d MiB, memory-limit exit=%t", r.proc.ID, r.wrote, r.refused)
		if r.refused && r.wrote == 512 {
			denied++
		}
		if !r.refused && r.wrote == 700 {
			survivor = r.proc
		}
	}
	checkLargeUsage(t, "two writers at 512 MiB each", peak, 1024, 2)
	if survivor == nil || denied != 1 {
		t.Fatal("expected exactly one rejected writer")
	}
	checkLargeUsage(t, "survivor", k.Usage(), 700, 1)
	survivor.Unmap(largeBase, 700*largeMiB)
	checkLargeUsage(t, "released", k.Usage(), 0, 1)
	largePrivateMap(t, survivor, 1024)
	fillLargeRange(t, survivor, block, 1024)
	checkLargeUsage(t, "full budget reused", k.Usage(), 1024, 1)
	survivor.exit(0, 0, nil)
	checkLargeUsage(t, "all released", k.Usage(), 0, 0)
}
