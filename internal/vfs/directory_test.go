package vfs

import (
	"errors"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func checkDirectory(t *testing.T, f *FS, name string, want ...string) {
	t.Helper()
	dir, err := f.Lookup(name, true)
	check(t, err)
	entries, err := dir.ReadDir()
	check(t, err)
	if len(entries) != len(want) {
		t.Fatalf("%s: got %v, want %v", name, entries, want)
	}
	for i, child := range want {
		node, err := f.Lookup(path.Join(name, child), false)
		check(t, err)
		if entries[i].Name != child || entries[i].Info != node.Stat() {
			t.Fatalf("%s entry %d: got %+v, want %s %+v", name, i, entries[i], child, node.Stat())
		}
	}
}

func TestDirectoryIndexMutations(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/a/sub", 0755))
	check(t, f.MkdirAll("/b/sub", 0755))
	check(t, f.WriteFile("/a/sub/log", nil, 0644))
	check(t, f.WriteFile("/b/sub/old", nil, 0644))
	checkDirectory(t, f, "/a/sub", "log")
	checkDirectory(t, f, "/b/sub", "old")
	check(t, f.Link("/a/sub/log", "/a/sub/alias"))
	checkDirectory(t, f, "/a/sub", "alias", "log")
	check(t, f.WriteFile("/a/sub/log", []byte("new"), 0600))
	checkDirectory(t, f, "/a/sub", "alias", "log")
	dir, err := f.Open("/a/sub", oDirectory, 0)
	check(t, err)
	defer dir.Close()
	check(t, f.RenameAt2("/a", "/b", RenameExchange))
	checkDirectory(t, f, "/a/sub", "old")
	checkDirectory(t, f, "/b/sub", "alias", "log")
	check(t, f.Rename("/b/sub/log", "/a/sub/old"))
	checkDirectory(t, f, "/b/sub", "alias")
	checkFile(t, f, "/a/sub/old", "new")
	if err := f.Remove("/b/sub", true); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatal(err)
	}
	check(t, f.RenameAt2("/b/sub/alias", "/a/moved", RenameWhiteout))
	checkDirectory(t, f, "/b/sub", "alias")
	page, err := dir.ReadDirAt(0, math.MaxInt64)
	check(t, err)
	if len(page) != 1 || !page[0].Whiteout {
		t.Fatal(page)
	}
	check(t, f.Remove("/b/sub/alias", false))
	check(t, f.Remove("/b/sub", true))
	check(t, f.MkdirAll("/b/sub/new", 0755))
	page, err = dir.ReadDir()
	check(t, err)
	if len(page) != 0 {
		t.Fatalf("unlinked directory exposed replacement: %v", page)
	}
}

func TestDirectoryIndexRestore(t *testing.T) {
	file := filepath.Join(t.TempDir(), "disk")
	f := New()
	check(t, f.Persist(file, ""))
	check(t, f.Mkdir("/mnt", 0755))
	check(t, f.WriteFile("/mnt/base", nil, 0600))
	check(t, f.Link("/mnt/base", "/link"))
	checkDirectory(t, f, "/", "link", "mnt")
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 0755}))
	check(t, f.WriteFile("/mnt/tmp", nil, 0600))
	checkDirectory(t, f, "/", "link", "mnt")
	img, err := f.Snapshot()
	check(t, err)
	check(t, f.Close())

	r, err := Restore(img)
	check(t, err)
	defer r.Close()
	checkDirectory(t, r, "/", "link", "mnt")
	checkDirectory(t, r, "/mnt", "tmp")
	check(t, r.UnmountGuest("/mnt", false))
	checkDirectory(t, r, "/", "link", "mnt")
	checkDirectory(t, r, "/mnt", "base")

	disk := New()
	defer disk.Close()
	check(t, disk.Persist(file, ""))
	checkDirectory(t, disk, "/", "link", "mnt")
	check(t, disk.Rename("/mnt", "/new"))
	checkDirectory(t, disk, "/new", "base")
	check(t, disk.Remove("/link", false))
	checkDirectory(t, disk, "/new", "base")
}

func TestReopenRenamedDirectoryByInode(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.Mkdir("/mnt", 0755))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 0755}))
	check(t, f.Mkdir("/mnt/a", 0755))
	check(t, f.WriteFile("/mnt/a/x", nil, 0600))
	dir, err := f.Open("/mnt/a", oDirectory, 0)
	check(t, err)
	check(t, f.Rename("/mnt/a", "/mnt/b"))
	check(t, f.Mkdir("/mnt/a", 0755))
	img, err := f.Snapshot()
	check(t, err)
	r, err := Restore(img)
	check(t, err)
	defer r.Close()
	// Older snapshots retained the path originally passed to open.
	reopened, err := r.Reopen("/mnt/a", dir.Stat().Ino, oDirectory)
	check(t, err)
	entries, err := reopened.ReadDir()
	check(t, err)
	if reopened.Path() != "/mnt/b" || len(entries) != 1 || entries[0].Name != "x" {
		t.Fatalf("reopened %q with entries %v", reopened.Path(), entries)
	}
}

func TestOpenDirectoryAcrossMounts(t *testing.T) {
	for _, target := range []string{"/source/dir", "/alias/dir"} {
		t.Run(target, func(t *testing.T) {
			f := New()
			defer f.Close()
			check(t, f.MkdirAll("/source/dir", 0755))
			check(t, f.Mkdir("/alias", 0755))
			check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/source", Target: "/alias"}))
			check(t, f.WriteFile(target+"/base", nil, 0600))
			dir, err := f.Open(target, oDirectory, 0)
			check(t, err)
			check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: target, Mode: 0755}))
			check(t, f.WriteFile(target+"/tmp", nil, 0600))
			checkOpen := func(d *Node, want string) {
				t.Helper()
				entries, err := d.ReadDirAt(0, 1)
				check(t, err)
				if d.Path() != target || len(entries) != 1 || entries[0].Name != want {
					t.Fatalf("directory %q: got %v, want %q in %q", d.Path(), entries, want, target)
				}
			}
			checkOpen(dir, "base")
			img, err := f.Snapshot()
			check(t, err)
			r, err := Restore(img)
			check(t, err)
			defer r.Close()
			reopened, err := r.Reopen(target, dir.Stat().Ino, oDirectory)
			check(t, err)
			checkOpen(reopened, "base")
			check(t, r.UnmountGuest(target, false))

			tmp, err := f.Open(target, oDirectory, 0)
			check(t, err)
			check(t, f.UnmountGuest(target, true))
			checkOpen(tmp, "tmp")
			checkDirectory(t, f, target, "base")
		})
	}
}

func TestDirectoryIndexMounts(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/source/dir", 0755))
	check(t, f.Mkdir("/alias", 0755))
	check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/source", Target: "/alias"}))
	checkDirectory(t, f, "/alias", "dir")
	f.CloneMounts(1)
	view := f.View(1)
	check(t, view.MountGuest(GuestMount{Type: "tmpfs", Target: "/alias/dir", Mode: 0700}))
	checkDirectory(t, view, "/alias", "dir")
	checkDirectory(t, f, "/alias", "dir")
	check(t, view.UnmountGuest("/alias/dir", false))
	host := t.TempDir()
	check(t, f.Mount(host, "/source/dir", false))
	checkDirectory(t, f, "/alias", "dir")
	dir, err := f.Lookup("/alias/dir", true)
	check(t, err)
	for _, name := range []string{"z", "a"} {
		check(t, os.WriteFile(filepath.Join(host, name), nil, 0600))
		page, err := dir.ReadDirAt(0, 1)
		check(t, err)
		if len(page) != 1 || page[0].Name != name {
			t.Fatalf("first host entry: %v, want %s", page, name)
		}
	}
	check(t, os.Mkdir(filepath.Join(host, "child"), 0755))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/alias/dir/child", Mode: 0700}))
	checkDirectory(t, f, "/alias/dir", "a", "child", "z")
	check(t, f.UnmountGuest("/alias/dir/child", false))
	check(t, f.Unmount("/source/dir"))
	checkDirectory(t, f, "/alias", "dir")
	checkDirectory(t, f, "/alias/dir")
}

func TestOpenHostDirectoryAfterRename(t *testing.T) {
	f := New()
	defer f.Close()
	host := t.TempDir()
	before, after := filepath.Join(host, "dir"), filepath.Join(host, "moved")
	check(t, os.Mkdir(before, 0755))
	check(t, os.WriteFile(filepath.Join(before, "old"), []byte("before"), 0600))
	check(t, f.Mount(host, "/mnt", true))
	d, err := f.Open("/mnt/dir", oDirectory, 0)
	check(t, err)
	ino := d.Stat().Ino
	if err := os.Rename(before, after); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("host does not permit renaming an open directory: %v", err)
		}
		t.Fatal(err)
	}
	check(t, os.Mkdir(before, 0755))
	check(t, os.WriteFile(filepath.Join(before, "new"), nil, 0600))
	check(t, os.WriteFile(filepath.Join(before, "old"), nil, 0600))
	checkDirectory(t, f, "/mnt/dir", "new", "old")
	check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/mnt/dir/new", Target: "/mnt/dir/old"}))
	entries, err := d.ReadDir()
	check(t, err)
	if d.Stat().Ino != ino || len(entries) != 1 || entries[0].Name != "old" || entries[0].Size != 6 {
		t.Fatalf("original directory %d now %d: %v", ino, d.Stat().Ino, entries)
	}
	check(t, os.WriteFile(filepath.Join(after, "added"), nil, 0600))
	entries, err = d.ReadDirAt(0, 1)
	check(t, err)
	if len(entries) != 1 || entries[0].Name != "added" {
		t.Fatal(entries)
	}
	check(t, d.Close())
	if _, err := d.ReadDir(); !errors.Is(err, syscall.EBADF) {
		t.Fatal(err)
	}
}

func TestHostDirectoryPages(t *testing.T) {
	f := New()
	defer f.Close()
	host := t.TempDir()
	for _, name := range []string{"a", "c", "d"} {
		check(t, os.WriteFile(filepath.Join(host, name), nil, 0600))
	}
	check(t, f.Mount(host, "/mnt", false))
	pathOnly, err := f.Open("/mnt", oPath|oDirectory, 0)
	check(t, err)
	if _, err := pathOnly.ReadDirAt(0, 1); !errors.Is(err, syscall.EBADF) {
		t.Fatal(err)
	}
	check(t, pathOnly.Close())
	d, err := f.Open("/mnt", oDirectory, 0)
	check(t, err)
	defer d.Close()
	page := func(offset int64, want string, size int64) {
		t.Helper()
		entries, err := d.ReadDirAt(offset, 1)
		check(t, err)
		if len(entries) != 1 || entries[0].Name != want || entries[0].Size != size {
			t.Fatalf("offset %d: %v, want %s size %d", offset, entries, want, size)
		}
	}
	page(0, "a", 0)
	check(t, os.WriteFile(filepath.Join(host, "c"), []byte("abc"), 0600))
	page(1, "c", 3)
	check(t, os.WriteFile(filepath.Join(host, "b"), nil, 0600))
	stamp := time.Unix(1000000000, 0)
	check(t, os.Chtimes(host, stamp, stamp))
	page(1, "b", 0)
	check(t, os.Remove(filepath.Join(host, "a")))
	check(t, os.Chtimes(host, stamp, stamp))
	page(0, "b", 0)
	page(1, "c", 3)
	check(t, os.Remove(filepath.Join(host, "c")))
	check(t, os.Chtimes(host, stamp, stamp))
	page(1, "d", 0)
	check(t, f.Unmount("/mnt"))
	page(0, "b", 0)
	entries, err := d.ReadDirAt(math.MaxInt64, math.MaxInt64)
	check(t, err)
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

func TestDetachedDirectorySnapshot(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.Mkdir("/mnt", 0755))
	f.CloneMounts(7)
	view := f.View(7)
	m := GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 0755}
	check(t, view.MountGuest(m))
	check(t, view.Mkdir("/mnt/dir", 0755))
	check(t, view.WriteFile("/mnt/dir/start", []byte("hello"), 0600))
	file, err := view.Open("/mnt/dir/start", 0, 0)
	check(t, err)
	fileName, fileIno := file.Path(), file.Stat().Ino
	check(t, view.Rename(fileName, "/mnt/dir/kept"))
	unlinked, err := view.Open(fileName, oCreate, 0600)
	check(t, err)
	unlinkedIno := unlinked.Stat().Ino
	check(t, view.Remove(fileName, false))
	d, err := view.Open("/mnt/dir", oDirectory, 0)
	check(t, err)
	name, ino := d.Path(), d.Stat().Ino
	id, backing := d.MountIdentity()
	check(t, view.UnmountGuest("/mnt", true))
	check(t, view.MountGuest(m))
	check(t, view.Mkdir("/mnt/dir", 0755))
	check(t, view.WriteFile("/mnt/dir/new", nil, 0600))
	img, err := f.Snapshot()
	check(t, err)
	check(t, view.Mkdir("/moved", 0755))
	check(t, view.MoveGuest("/mnt", "/moved"))
	if d.Path() != name {
		t.Fatalf("moving replacement mount changed detached path to %q", d.Path())
	}
	check(t, view.PivotGuest("/moved", "/moved/dir"))
	if d.Path() != name {
		t.Fatalf("pivoting replacement mount changed detached path to %q", d.Path())
	}
	check(t, file.Close())
	check(t, unlinked.Close())
	check(t, d.Close())
	if f.files[backing] != nil {
		t.Fatal("detached directory retained after last close")
	}
	r, err := Restore(img)
	check(t, err)
	defer r.Close()
	view = r.View(7)
	checkDirectory(t, view, "/mnt/dir", "new")
	old, err := view.Reopen(name, ino, oDirectory)
	check(t, err)
	other, err := view.Reopen(name, ino, oDirectory)
	check(t, err)
	check(t, other.Close())
	if got, p := old.MountIdentity(); got != id || p != backing || old.Path() != "/mnt/dir" {
		t.Fatalf("restored mount %d %q at %q", got, p, old.Path())
	}
	renamed, err := view.Reopen(fileName, fileIno, 0)
	check(t, err)
	if got, p := renamed.MountIdentity(); got != id || p != backing+"/kept" {
		t.Fatalf("renamed file restored at mount %d %q", got, p)
	}
	orphan, err := view.Reopen(fileName, unlinkedIno, 0)
	check(t, err)
	if got, p := orphan.MountIdentity(); got != id || p != backing+"/start" {
		t.Fatalf("unlinked file restored at mount %d %q", got, p)
	}
	check(t, view.UnmountGuest("/mnt", false))
	check(t, orphan.Close())
	entries, err := old.ReadDir()
	check(t, err)
	if len(entries) != 1 || entries[0].Name != "kept" || entries[0].Size != 5 {
		t.Fatal(entries)
	}
	check(t, old.Close())
	if r.files[backing] == nil {
		t.Fatal("closing directory discarded the open file's mount")
	}
	check(t, renamed.Close())
	if len(r.files) != 2 || len(view.detached) != 0 {
		t.Fatal("restored detached tree retained after last close")
	}
}

func BenchmarkHostDirectoryPage(b *testing.B) {
	for _, count := range []int{128, 2048} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			f := New()
			defer f.Close()
			host := b.TempDir()
			for i := range count {
				if err := os.WriteFile(filepath.Join(host, strconv.Itoa(i)), nil, 0600); err != nil {
					b.Fatal(err)
				}
			}
			if err := f.Mount(host, "/mnt", true); err != nil {
				b.Fatal(err)
			}
			d, err := f.Open("/mnt", oDirectory, 0)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := d.ReadDirAt(0, 8); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if entries, err := d.ReadDirAt(16, 8); err != nil || len(entries) != 8 {
					b.Fatal(entries, err)
				}
			}
		})
	}
}

func BenchmarkDirectoryIndex(b *testing.B) {
	for _, count := range []int{100, 50000} {
		b.Run("unrelated="+strconv.Itoa(count), func(b *testing.B) {
			f := New()
			defer f.Close()
			f.insert("/other", Directory|0755, nil)
			for i := range count {
				f.insert("/other/"+strconv.Itoa(i), Regular|0600, nil)
			}
			f.insert("/dir", Directory|0755, nil)
			for i := range 32 {
				f.insert("/dir/"+strconv.Itoa(i), Regular|0600, nil)
			}
			dir, err := f.Lookup("/dir", true)
			if err != nil {
				b.Fatal(err)
			}
			b.Run("read", func(b *testing.B) {
				for b.Loop() {
					if entries, err := dir.ReadDirAt(16, 8); err != nil || len(entries) != 8 {
						b.Fatal(entries, err)
					}
				}
			})
			b.Run("rename", func(b *testing.B) {
				a, z := "/dir/0", "/dir/z"
				for b.Loop() {
					if err := f.Rename(a, z); err != nil {
						b.Fatal(err)
					}
					a, z = z, a
				}
			})
		})
	}
}
