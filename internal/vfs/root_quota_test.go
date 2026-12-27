package vfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func checkRootBlocks(t *testing.T, f *FS, wantTotal, wantFree uint64) {
	t.Helper()
	total, free := f.RootBlocks()
	if total != wantTotal || free != wantFree {
		t.Fatalf("root blocks = %d total, %d free; want %d, %d", total, free, wantTotal, wantFree)
	}
}

func TestRootQuotaPages(t *testing.T) {
	text := strings.Repeat("a", 2*pageSize)
	f := testRoot(t, text)
	defer f.Close()
	limit := int64(2*pageSize - 1)
	check(t, f.SetRootFSSize(&limit))
	checkRootBlocks(t, f, 1, 1)
	n, err := f.Open("/hard", 2, 0)
	check(t, err)
	for _, off := range []int64{1, 2} {
		_, err := n.WriteAt([]byte("b"), off)
		check(t, err)
	}
	checkRootBlocks(t, f, 1, 0)
	if written, err := n.WriteAtAs([]byte("cd"), pageSize-1, true); written != 1 || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("cross-page write = %d, %v", written, err)
	}
	changed := "abb" + text[3:pageSize-1] + "c" + text[pageSize:]
	checkFile(t, f, "/bin/file", changed)
	if err := n.PunchHole(pageSize+1, 1); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	checkFile(t, f, "/hard", changed)
	check(t, n.PunchHole(0, pageSize))
	checkRootBlocks(t, f, 1, 1)
	if cached, _, err := n.CachePages(0, 0); err != nil || cached != 1 {
		t.Fatalf("cached pages after hole punch: %d, %v", cached, err)
	}
	checkFile(t, f, "/hard", strings.Repeat("\x00", pageSize)+text[pageSize:])
	_, err = n.WriteAt([]byte("z"), 0)
	check(t, err)
	checkFile(t, f, "/hard", "z"+strings.Repeat("\x00", pageSize-1)+text[pageSize:])
	check(t, f.Remove("/hard", false))
	check(t, f.Remove("/bin/file", false))
	checkRootBlocks(t, f, 1, 0)
	dup, err := n.Dup()
	check(t, err)
	check(t, n.Close())
	checkRootBlocks(t, f, 1, 0)
	check(t, dup.Close())
	checkRootBlocks(t, f, 1, 1)
}

func TestRootQuotaPersistence(t *testing.T) {
	for _, kind := range []string{"file", "directory"} {
		t.Run(kind, func(t *testing.T) {
			file, dir := "", ""
			if kind == "file" {
				file = filepath.Join(t.TempDir(), "disk")
			} else {
				dir = t.TempDir()
			}
			open := func() *FS {
				f := testRoot(t, "base")
				check(t, f.Persist(file, dir))
				return f
			}
			f := open()
			n, err := f.Open("/hard", 2, 0)
			check(t, err)
			_, err = n.WriteAt([]byte("x"), 1<<40)
			check(t, err)
			check(t, f.Close())

			f = open()
			limit := int64(2 * pageSize)
			check(t, f.SetRootFSSize(&limit))
			checkRootBlocks(t, f, 2, 1)
			check(t, f.Close())

			f = open()
			check(t, f.SetRootFSSize(nil))
			checkRootBlocks(t, f, 2, 1)
			n, err = f.Open("/hard", 2, 0)
			check(t, err)
			check(t, n.Preallocate(1<<41, 1<<41+10, true, false))
			checkRootBlocks(t, f, 2, 0)
			data, err := f.Snapshot()
			check(t, err)
			check(t, f.Close())
			f, err = Restore(data)
			check(t, err)
			checkRootBlocks(t, f, 2, 0)
			check(t, f.Persist(file, dir))
			checkRootBlocks(t, f, 2, 0)
			check(t, f.Close())

			f = open()
			checkRootBlocks(t, f, 2, 0)
			n, err = f.Open("/bin/file", 2, 0)
			check(t, err)
			check(t, n.PunchHole(1<<41, pageSize))
			checkRootBlocks(t, f, 2, 1)
			check(t, f.Close())
			f = open()
			checkRootBlocks(t, f, 2, 1)
			check(t, f.SetRootFSSize(new(int64)))
			check(t, f.Close())
			f = open()
			check(t, f.WriteFile("/other", make([]byte, 3*pageSize), 0600))
			check(t, f.Close())
		})
	}
}

func TestRootQuotaOverLimitReplace(t *testing.T) {
	f := New()
	defer f.Close()
	limit := int64(pageSize)
	check(t, f.WriteFile("/a", make([]byte, 2*pageSize), 0600))
	check(t, f.SetRootFSSize(&limit))
	checkRootBlocks(t, f, 1, 0)
	data := bytes.Repeat([]byte("b"), 2*pageSize)
	check(t, f.WriteFile("/a", data, 0600))
	if err := f.WriteFile("/a", append(data, 'c'), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	checkFile(t, f, "/a", string(data))
	if err := f.WriteFile("/b", data[:1], 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	if _, err := f.Lookup("/b", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed write left a file")
	}
	check(t, f.WriteFile("/a", nil, 0600))
	checkRootBlocks(t, f, 1, 1)
}

func TestRootQuotaMountsAndConcurrency(t *testing.T) {
	f := New()
	defer f.Close()
	limit := int64(pageSize)
	check(t, f.SetRootFSSize(&limit))
	check(t, f.MkdirAll("/dev/shm", 0755))
	check(t, f.Mkdir("/tmp", 0755))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/tmp"}))
	check(t, f.Mount(t.TempDir(), "/host", false))
	for _, target := range []string{"/dev/shm/a", "/tmp/a", "/host/a"} {
		check(t, f.WriteFile(target, make([]byte, 2*pageSize), 0600))
	}
	checkRootBlocks(t, f, 1, 1)
	check(t, f.Mkdir("/store", 0755))
	check(t, f.Mkdir("/alias", 0755))
	check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/store", Target: "/alias"}))
	f.CloneMounts(20)
	var wg sync.WaitGroup
	for _, pair := range []struct {
		fs   *FS
		name string
	}{{f, "/store/a"}, {f.View(20), "/alias/b"}} {
		wg.Go(func() {
			if err := pair.fs.WriteFile(pair.name, []byte("x"), 0600); err != nil && !errors.Is(err, syscall.ENOSPC) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	d, err := f.Lookup("/store", true)
	check(t, err)
	entries, err := d.ReadDir()
	check(t, err)
	if len(entries) != 1 {
		t.Fatal(entries)
	}
	checkRootBlocks(t, f, 1, 0)
	check(t, f.WriteFile("/empty", nil, 0600))
	check(t, f.Rename("/empty", "/store/"+entries[0].Name))
	checkRootBlocks(t, f, 1, 1)
}

func TestRootQuotaMappedRegrowth(t *testing.T) {
	f := New()
	defer f.Close()
	limit := int64(pageSize)
	check(t, f.SetRootFSSize(&limit))
	n, err := f.Open("/mapped", oCreate|2, 0600)
	check(t, err)
	check(t, n.Truncate(pageSize))
	page, err := n.SharedPage(0)
	check(t, err)
	check(t, n.Truncate(0))
	check(t, f.WriteFile("/other", []byte("x"), 0600))
	if err := n.Truncate(1); !errors.Is(err, syscall.ENOSPC) || n.Stat().Size != 0 {
		t.Fatalf("regrowth failed to respect the budget: %v", err)
	}
	check(t, f.Remove("/other", false))
	if _, err := n.WriteAt([]byte("x"), pageSize); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("a sparse write must charge live mapped pages in the gap: %v", err)
	}
	checkRootBlocks(t, f, 1, 1)
	check(t, n.Truncate(1))
	checkRootBlocks(t, f, 1, 0)
	page[0] = 'y'
	checkFile(t, f, "/mapped", "y")
}

func TestRootQuotaMappedReservationRestore(t *testing.T) {
	dir := t.TempDir()
	f := New()
	check(t, f.Persist("", dir))
	limit := int64(pageSize)
	check(t, f.SetRootFSSize(&limit))
	n, err := f.Open("/mapped", oCreate|2, 0600)
	check(t, err)
	check(t, n.Truncate(pageSize))
	_, err = n.SharedPage(0)
	check(t, err)
	check(t, n.Truncate(0))
	check(t, n.Preallocate(pageSize, 2*pageSize, true, false))
	data, err := f.Snapshot()
	check(t, err)
	check(t, f.Close())
	restored, err := Restore(data)
	check(t, err)
	disk := New()
	check(t, disk.Persist("", dir))
	for _, fs := range []*FS{restored, disk} {
		checkRootBlocks(t, fs, 1, 0)
		n, err := fs.Open("/mapped", 2, 0)
		check(t, err)
		if _, err := n.WriteAt([]byte("x"), 0); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("stale mapped page replaced a reservation: %v", err)
		}
		check(t, n.PunchHole(pageSize, pageSize))
		checkRootBlocks(t, fs, 1, 1)
		check(t, fs.Close())
	}
}

func TestRootQuotaEnableAfterSnapshot(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/dev/shm", 0755))
	files := map[string]uint64{}
	for _, name := range []string{"/file", "/dev/shm/file"} {
		check(t, f.WriteFile(name, []byte("x"), 0600))
		n, err := f.Open(name, 2, 0)
		check(t, err)
		files[name] = n.Stat().Ino
		check(t, f.Remove(name, false))
	}
	data, err := f.Snapshot()
	check(t, err)
	restored, err := Restore(data)
	check(t, err)
	defer restored.Close()
	check(t, restored.SetRootFSSize(new(int64(2*pageSize))))
	handles := map[string]*Node{}
	for name, ino := range files {
		handles[name], err = restored.Reopen(name, ino, 2)
		check(t, err)
	}
	restored.ReleaseRootOrphans()
	checkRootBlocks(t, restored, 2, 1)
	check(t, handles["/file"].Close())
	checkRootBlocks(t, restored, 2, 2)
}
