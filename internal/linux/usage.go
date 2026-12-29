package linux

import (
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

var ErrMemoryLimit = vfs.ErrMemoryLimit

// Usage excludes emulator, JIT, archive and host filesystem overhead.
type Usage struct {
	CPUTime                       time.Duration
	MemoryBytes, MemoryLimitBytes int64
	RootFSBytes, RootFSLimitBytes int64
	Tasks                         int
	Volumes                       map[string]int64
	VolumeError                   error
}

func (k *Kernel) Usage() Usage {
	k.mu.Lock()
	defer k.mu.Unlock()
	u := Usage{MemoryLimitBytes: k.ResidentMemoryBytes}
	for _, busy := range k.usage.Busy {
		u.CPUTime += busy
	}
	for _, t := range k.tasks {
		if !t.Exited {
			u.Tasks++
		}
	}
	u.MemoryBytes = int64(k.residentCount(residentScan{})) * memory.PageSize
	u.RootFSBytes, u.RootFSLimitBytes, u.Volumes, u.VolumeError = k.FS.StorageUsage()
	return u
}

// KillTree terminates just this Spawn and its descendants, including
// reparented background workers. It is safe to repeat after Wait.
func (p *Process) KillTree() error {
	k := p.kernel
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, t := range k.tasks {
		if !t.Exited && (t.SpawnID == int(p.PID) || t.proc == p) {
			t.exit(137, 9, nil)
		}
	}
	notifyReady(k.ready)
	return nil
}

func (p *Process) TreeTasks() int {
	k := p.kernel
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, t := range k.tasks {
		if !t.Exited && (t.SpawnID == int(p.PID) || t.proc == p) {
			n++
		}
	}
	return n
}

type residentScan struct {
	replace  *task
	next     *memory.Space
	skip     *memory.Space
	addr     uint64
	fsLocked bool
}

func (k *Kernel) residentCount(scan residentScan) int64 {
	pages := make(map[*[memory.PageSize]byte]struct{})
	seen := make(map[*memory.Space]bool)
	visit := func(s *memory.Space) {
		if s != nil && !seen[s] {
			seen[s] = true
			s.AddResident(pages, scan.skip, scan.addr)
		}
	}
	visit(scan.next)
	for _, t := range k.tasks {
		if t != scan.replace {
			visit(t.Space)
		}
		for _, f := range t.fds {
			if f.secret != nil {
				f.secret.AddResident(pages)
			}
		}
	}
	for _, obj := range k.ipc.Objects {
		for _, p := range obj.pages {
			pages[p] = struct{}{}
		}
	}
	k.FS.MemoryPages(pages, scan.fsLocked)
	return int64(len(pages))
}

// The upper bound only grows on allocations. Reconcile freed pages and
// aliases on pressure, avoiding a page-table scan on every anonymous fault.
func (k *Kernel) admitMemory(n int64, scan residentScan) bool {
	if k.ResidentMemoryBytes == 0 {
		return true
	}
	limit := k.ResidentMemoryBytes / memory.PageSize
	if k.pageBound+n <= limit {
		k.pageBound += n
		return true
	}
	used := k.residentCount(scan)
	if used+n > limit {
		return false
	}
	k.pageBound = used + n
	return true
}

func (k *Kernel) admitPages(n int64, s *memory.Space, addr uint64) bool {
	return k.admitMemory(n, residentScan{skip: s, addr: addr})
}

// Before publishing a new exec image account only for mappings that
// survive exec. Cached ELF templates themselves are host-side state.
func (k *Kernel) admitExec(t *task, next *memory.Space) bool {
	if k.ResidentMemoryBytes == 0 {
		return true
	}
	used := k.residentCount(residentScan{replace: t, next: next})
	if used > k.ResidentMemoryBytes/memory.PageSize {
		return false
	}
	k.pageBound = used
	next.Admit = k.admitPages
	return true
}

func (t *task) checkMappings(addr, n uint64) bool {
	if t.ResidentMemoryBytes == 0 {
		return true
	}
	pages := int64(memory.Up(n) / memory.PageSize)
	if t.pageBound+pages <= t.ResidentMemoryBytes/memory.PageSize {
		t.pageBound += pages
		return true
	}
	current := t.residentCount(residentScan{})
	if current > t.ResidentMemoryBytes/memory.PageSize {
		t.Unmap(addr, n)
		return false
	}
	t.pageBound = current
	return true
}

func (t *task) memoryFailure() bool {
	if t.Space == nil || !t.MemoryFault {
		return false
	}
	t.MemoryFault = false
	for _, c := range t.tasks {
		if c.Group == t.Group && c.ID != t.Group && !c.Exited {
			c.exit(137, 9, ErrMemoryLimit)
		}
	}
	if leader := t.tasks[t.Group]; leader != nil && !leader.Exited {
		leader.exit(137, 9, ErrMemoryLimit)
	}
	return true
}

// CheckMoveSource runs with the kernel's MemoryLock held by the SDK. The
// filesystem can retain pages after munmap, so inspect live page tables.
func (k *Kernel) CheckMoveSource(name string) error {
	return k.FS.CheckMoveSource(name, func() map[*[memory.PageSize]byte]struct{} {
		pages := make(map[*[memory.PageSize]byte]struct{})
		seen := make(map[*memory.Space]bool)
		for _, t := range k.tasks {
			space := t.Space
			if space == nil || seen[space] {
				continue
			}
			seen[space] = true
			for _, p := range space.AllPages {
				if p.Shared && p.Prot&memory.Write != 0 && p.Data != nil {
					pages[p.Data] = struct{}{}
				}
			}
		}
		return pages
	})
}
