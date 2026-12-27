package vfs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func checkFile(t *testing.T, f *FS, name, want string) {
	t.Helper()
	got, err := f.ReadFile(name)
	if err != nil || string(got) != want {
		t.Fatalf("read %s: %q %v", name, got, err)
	}
}
func TestNamespace(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/tree/inner/", 0755))
	check(t, f.Symlink("tree/inner", "/dir"))
	check(t, f.Symlink("../file", "/tree/inner/link"))
	check(t, f.WriteFile("/dir/link", []byte("test"), 0640))
	checkFile(t, f, "/dir/../file", "test")
	check(t, f.Link("/tree/file", "/alias"))
	n, err := f.Open("/dir/link", 2, 0)
	check(t, err)
	defer n.Close()
	check(t, n.Chmod(04750))
	check(t, n.Chown(100, 101))
	check(t, n.Chtimes(123, 456))
	a, err := f.Lookup("/alias", false)
	check(t, err)
	if i := a.Stat(); i != n.Stat() || i.Nlink != 2 || i.Mode != 0104750 || i.UID != 100 || i.GID != 101 || i.Atime != 123 || i.Mtime != 456 {
		t.Fatal(i)
	}
	check(t, f.Rename("/tree", "/new"))
	if n.Path() != "/new/file" {
		t.Fatal(n.Path())
	}
	d, err := f.Open("/new", oDirectory, 0)
	check(t, err)
	defer d.Close()
	items, err := d.ReadDir()
	check(t, err)
	if len(items) != 2 || items[0].Name != "file" || items[1].Name != "inner" || d.Stat().Nlink != 3 {
		t.Fatal(items, d.Stat())
	}
	check(t, f.Remove("/alias", false))
	check(t, f.Remove("/new/file", false))
	if n.Stat().Nlink != 0 {
		t.Fatal(n.Stat())
	}
	var buf [4]byte
	_, err = n.ReadAt(buf[:], 0)
	check(t, err)
	if string(buf[:]) != "test" {
		t.Fatal(buf)
	}
}
func TestReopenRegular(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.Mount(t.TempDir(), "/data", false))
	for _, name := range []string{"/file", "/data/file"} {
		check(t, f.WriteFile(name, []byte("original"), 0600))
		n, err := f.Open(name, 2, 0)
		check(t, err)
		if name == "/file" {
			check(t, f.Remove(name, false))
			check(t, f.WriteFile(name, []byte("replacement"), 0600))
		}
		path, err := n.Reopen(oPath | oTrunc)
		check(t, err)
		check(t, n.Close())
		if path.Stat().Size != 8 {
			t.Fatalf("O_PATH truncated %s", name)
		}
		reader, err := path.Reopen(oTrunc)
		check(t, err)
		check(t, path.Close())
		if reader.Stat().Size != 0 {
			t.Fatalf("O_TRUNC did not truncate %s", name)
		}
		if _, err := reader.WriteAt([]byte("x"), 0); !errors.Is(err, syscall.EBADF) {
			t.Fatalf("read-only write to %s: %v", name, err)
		}
		check(t, reader.Close())
	}
	checkFile(t, f, "/file", "replacement")
	checkFile(t, f, "/data/file", "")
}

func TestLinuxPathErrors(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.Mkdir("/a", 0755))
	check(t, f.Symlink("a", "/b"))
	check(t, f.Symlink("loop", "/loop"))
	check(t, f.Symlink("missing", "/dangling"))
	check(t, f.WriteFile("/f", nil, 0644))
	for _, v := range []struct {
		name  string
		flags int
		want  error
	}{
		{"/loop", 0, syscall.ELOOP},
		{"/b", oNoFollow, syscall.ELOOP},
		{"/dangling", oCreate | oExcl, syscall.EEXIST},
		{"/f/..", 0, syscall.ENOTDIR},
		{"/f", oDirectory, syscall.ENOTDIR},
		{"/b", 2, syscall.EISDIR},
		{"/missing/file", oCreate, syscall.ENOENT},
	} {
		if _, err := f.Open(v.name, v.flags, 0644); !errors.Is(err, v.want) {
			t.Fatalf("%s %#x: %v", v.name, v.flags, err)
		}
	}
	if err := f.MkdirAll("/dangling", 0755); !errors.Is(err, syscall.ENOENT) {
		t.Fatal(err)
	}
	if err := f.Remove("/b/", true); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatal(err)
	}
	if err := f.Rename("/b", "/a/."); !errors.Is(err, syscall.EINVAL) {
		t.Fatal(err)
	}
	if err := f.Rename("/a", "/a/sub"); !errors.Is(err, syscall.EINVAL) {
		t.Fatal(err)
	}
	if err := f.Remove("/a/.", true); !errors.Is(err, syscall.EINVAL) {
		t.Fatal(err)
	}
	n, err := f.Open("/b", oPath|oNoFollow, 0)
	check(t, err)
	if n.Stat().Mode&TypeMask != Symlink {
		t.Fatal(n.Stat())
	}
	if _, e := n.ReadAt(make([]byte, 1), 0); !errors.Is(e, syscall.EBADF) {
		t.Fatal(e)
	}
}
func TestSparseFilesAndAppend(t *testing.T) {
	f := New()
	defer f.Close()
	n, err := f.Open("/large", oCreate|2, 0600)
	check(t, err)
	const offset = int64(1<<40 - 2)
	_, err = n.WriteAt([]byte("abcd"), offset)
	check(t, err)
	if n.Stat().Size != offset+4 || len(n.inode.pages) != 2 {
		t.Fatal(n.Stat())
	}
	check(t, n.Truncate(offset+1))
	check(t, n.Truncate(offset+4))
	buf := bytes.Repeat([]byte{255}, 7)
	k, err := n.ReadAt(buf, offset-2)
	if k != 6 || err != io.EOF || !bytes.Equal(buf, []byte{0, 0, 'a', 0, 0, 0, 255}) {
		t.Fatal(k, buf, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		h, err := f.Open("/log", oCreate|oAppend|1, 0600)
		check(t, err)
		wg.Go(func() {
			defer h.Close()
			for range 100 {
				if _, err := h.WriteAt([]byte("ok\n"), 0); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	checkFile(t, f, "/log", string(bytes.Repeat([]byte("ok\n"), 400)))
}
func TestHostMount(t *testing.T) {
	f := New()
	defer f.Close()
	dir := t.TempDir()
	check(t, f.Mkdir("/data", 0700))
	check(t, f.WriteFile("/data/hidden", []byte("underneath"), 0600))
	check(t, f.Mount(dir, "/data", false))
	check(t, f.WriteFile("/data/guest", []byte("guest"), 0644))
	data, err := os.ReadFile(filepath.Join(dir, "guest"))
	if err != nil || string(data) != "guest" {
		t.Fatal(string(data), err)
	}
	check(t, os.WriteFile(filepath.Join(dir, "host"), []byte("host"), 0644))
	checkFile(t, f, "/data/host", "host")
	check(t, f.Rename("/data/host", "/data/f"))
	d, err := f.Lookup("/data", true)
	check(t, err)
	items, err := d.ReadDir()
	check(t, err)
	if len(items) != 2 || items[0].Name != "f" || items[1].Name != "guest" {
		t.Fatal(items)
	}
	if err := f.Link("/data/f", "/x"); !errors.Is(err, syscall.EXDEV) {
		t.Fatal(err)
	}
	check(t, f.Unmount("/data"))
	checkFile(t, f, "/data/hidden", "underneath")
	check(t, f.Mount(dir, "/data", true))
	checkFile(t, f, "/data/f", "host")
	for _, err := range []error{f.WriteFile("/data/f", nil, 0600), f.WriteFile("/data/new", nil, 0600), f.Remove("/data/f", false), f.Mkdir("/data/sub", 0700)} {
		if !errors.Is(err, syscall.EROFS) {
			t.Fatal(err)
		}
	}
}
func testRoot(t *testing.T, text string) *FS {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, h := range []tar.Header{
		{Name: "bin", Typeflag: tar.TypeDir},
		{Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "bin"},
		{Name: "hard", Typeflag: tar.TypeLink, Linkname: "alias/file"},
		{Name: "alias/file", Typeflag: tar.TypeReg, Size: int64(len(text))},
	} {
		h.Mode, h.Uid, h.Gid, h.ModTime = 0755, 30, 31, time.Unix(10, 0)
		check(t, w.WriteHeader(&h))
		if h.Size > 0 {
			_, err := w.Write([]byte(text))
			check(t, err)
		}
	}
	check(t, w.Close())
	check(t, gz.Close())
	f, err := Load(&b)
	check(t, err)
	return f
}
func TestPersistence(t *testing.T) {
	for _, kind := range []string{"file", "dir"} {
		t.Run(kind, func(t *testing.T) {
			var file, dir string
			if kind == "file" {
				file = filepath.Join(t.TempDir(), "root")
			} else {
				dir = t.TempDir()
			}
			f := testRoot(t, "abcdef")
			check(t, f.Persist(file, dir))
			other := testRoot(t, "abcdef")
			if err := other.Persist(file, dir); err == nil {
				t.Fatal("concurrent writers")
			}
			n, err := f.Open("/hard", 2, 0)
			check(t, err)
			if i := n.Stat(); i.Nlink != 2 || i.UID != 30 || i.GID != 31 || i.Mtime != 10e9 {
				t.Fatal(i)
			}
			check(t, n.Truncate(4))
			check(t, n.Truncate(6))
			_, err = n.WriteAt([]byte("xy"), 1)
			check(t, err)
			check(t, f.Rename("/bin/file", "/bin/moved"))
			p, err := n.SharedPage(0)
			check(t, err)
			check(t, f.Sync())
			p[0] = 'z'
			snap, err := f.Snapshot()
			check(t, err)
			check(t, f.Close())
			restored, err := Restore(snap)
			check(t, err)
			check(t, restored.Persist(file, dir))
			checkFile(t, restored, "/alias/moved", "zxyd\x00\x00")
			check(t, restored.Close())
			check(t, other.Persist(file, dir))
			checkFile(t, other, "/hard", "zxyd\x00\x00")
			check(t, other.WriteFile("/hard", []byte("new"), 0644))
			check(t, other.Close())
			stale, err := Restore(snap)
			check(t, err)
			if err := stale.Persist(file, dir); err == nil {
				t.Fatal("accepted stale disk")
			}
			wrong := testRoot(t, "other")
			if err := wrong.Persist(file, dir); err == nil {
				t.Fatal("accepted mismatched base")
			}
		})
	}
}
func TestUnlinkedSnapshot(t *testing.T) {
	f := New()
	n, err := f.Open("/temp", oCreate|2, 0600)
	check(t, err)
	_, err = n.WriteAt([]byte("data"), 0)
	check(t, err)
	ino := n.Stat().Ino
	dup, err := n.Dup()
	check(t, err)
	check(t, f.Remove("/temp", false))
	check(t, n.Close())
	p, err := dup.SharedPage(0)
	check(t, err)
	ref := f.SharedPages()[p]
	check(t, f.WriteFile("/temp", []byte("new"), 0644))
	data, err := f.Snapshot()
	check(t, err)
	check(t, f.Close())
	r, err := Restore(data)
	check(t, err)
	defer r.Close()
	reopened, err := r.Reopen("/temp", ino, 2)
	check(t, err)
	shared, err := r.RestorePage(ref)
	check(t, err)
	shared[0] = 'D'
	buf := make([]byte, 4)
	_, err = reopened.ReadAt(buf, 0)
	if err != nil || string(buf) != "Data" {
		t.Fatal(buf, err)
	}
	checkFile(t, r, "/temp", "new")
}

func TestDirectoryExtentReuse(t *testing.T) {
	dir := t.TempDir()
	f := New()
	check(t, f.Persist("", dir))
	open := func(name string) *Node {
		n, err := f.Open(name, oCreate|2, 0600)
		check(t, err)
		_, err = n.WriteAt([]byte("abcd"), 0)
		check(t, err)
		return n
	}
	unchanged := open("/keep")
	written := open("/write")
	punched := open("/hole")
	mapped := open("/shared")
	check(t, f.Sync())
	ino := unchanged.Stat().Ino
	refs := f.disk.current.byInode[ino]
	if len(refs) != 1 || len(f.disk.current.parts) != 1 {
		t.Fatal("expected a single shared extent")
	}

	check(t, unchanged.Chmod(0644))
	_, err := written.WriteAt([]byte("x"), 1)
	check(t, err)
	check(t, punched.PunchHole(1, 2))
	p, err := mapped.SharedPage(0)
	check(t, err)
	p[0] = 'y'
	check(t, written.Sync())
	if got := f.disk.current.byInode[ino]; len(got) != 1 || &got[0] != &refs[0] {
		t.Fatal("metadata update rebuilt unchanged file extents")
	}
	check(t, f.Close())

	r := New()
	check(t, r.Persist("", dir))
	defer r.Close()
	checkFile(t, r, "/keep", "abcd")
	checkFile(t, r, "/write", "axcd")
	checkFile(t, r, "/hole", "a\x00\x00d")
	checkFile(t, r, "/shared", "ybcd")
}

func TestRestoredWriteBeforeDiskAttach(t *testing.T) {
	dir := t.TempDir()
	f := New()
	check(t, f.Persist("", dir))
	check(t, f.WriteFile("/file", []byte("old"), 0600))
	snapshot, err := f.Snapshot()
	check(t, err)
	check(t, f.Close())

	restored, err := Restore(snapshot)
	check(t, err)
	check(t, restored.WriteFile("/file", []byte("new"), 0600))
	check(t, restored.Persist("", dir))
	check(t, restored.Close())

	r := New()
	check(t, r.Persist("", dir))
	defer r.Close()
	checkFile(t, r, "/file", "new")
}

func TestDirectoryExtents(t *testing.T) {
	dir := t.TempDir()
	f := New()
	check(t, f.Persist("", dir))
	n, err := f.Open("/test", oCreate|2, 0600)
	check(t, err)
	_, err = n.WriteAt([]byte("abcd"), extentSize-2)
	check(t, err)
	check(t, f.Close())
	files, err := filepath.Glob(filepath.Join(dir, "*.extent"))
	check(t, err)
	if len(files) != 2 {
		t.Fatal(files)
	}
	r := New()
	check(t, r.Persist("", dir))
	n, err = r.Open("/test", 2, 0)
	check(t, err)
	var b [4]byte
	_, err = n.ReadAt(b[:], extentSize-2)
	check(t, err)
	if string(b[:]) != "abcd" {
		t.Fatal(b)
	}
	check(t, n.Truncate(extentSize))
	check(t, r.Close())
	files, err = filepath.Glob(filepath.Join(dir, "*.extent"))
	check(t, err)
	if len(files) != 1 {
		t.Fatal(files)
	}
	check(t, os.WriteFile(files[0], []byte("truncated"), 0600))
	if err = New().Persist("", dir); err == nil {
		t.Fatal("accepted corrupted extent")
	}
}

func TestExecutableIdentity(t *testing.T) {
	f := New()
	defer f.Close()
	f.insert("/bin", Regular|0755, []byte("first")).original = true
	check(t, f.Link("/bin", "/alias"))
	orig, key, err := f.Executable("/bin")
	check(t, err)
	other, second, err := f.Executable("/alias")
	check(t, err)
	if key == 0 || second != key || &orig[0] != &other[0] {
		t.Fatal("hard link identity")
	}
	ordinary, err := f.ReadFile("/alias")
	check(t, err)
	ordinary[0] = 'x'
	checkFile(t, f, "/bin", "first")
	n, err := f.Open("/alias", 2, 0)
	check(t, err)
	defer n.Close()
	if got := n.Immutable(); len(got) == 0 || &got[0] != &orig[0] {
		t.Fatal("missing immutable file view")
	}
	_, err = n.WriteAt([]byte("b"), 0)
	check(t, err)
	current, key, err := f.Executable("/bin")
	check(t, err)
	if n.Immutable() != nil || key != 0 || string(current) != "birst" || string(orig) != "first" {
		t.Fatal("write aliased the archive image")
	}
}

func TestTruncateMappedPages(t *testing.T) {
	for _, layout := range []string{"file", "directory"} {
		t.Run(layout, func(t *testing.T) {
			file, dir := "", ""
			if layout == "file" {
				file = filepath.Join(t.TempDir(), "disk")
			} else {
				dir = t.TempDir()
			}
			f := New()
			check(t, f.Persist(file, dir))
			n, err := f.Open("/mapped", oCreate|2, 0600)
			check(t, err)
			check(t, n.Truncate(pageSize*2))
			first, err := n.SharedPage(0)
			check(t, err)
			last, err := n.SharedPage(pageSize)
			check(t, err)
			first[0], first[1], last[0] = 'a', 'b', 'c'
			ref := f.SharedPages()[last]
			check(t, n.Truncate(1))
			if first[0] != 'a' || first[1] != 0 || last[0] != 0 || f.SharedPages()[last] != ref {
				t.Fatal("truncate kept stale bytes or discarded a mapping")
			}
			first[1], last[0] = 'x', 'y'
			snap, err := f.Snapshot()
			check(t, err)
			check(t, f.Close())

			f = New()
			check(t, f.Persist(file, dir))
			checkFile(t, f, "/mapped", "a")
			if f.files["/mapped"].pages[pageSize] != nil {
				t.Fatal("persisted a mapped page outside the file")
			}
			reopened, err := f.Open("/mapped", 2, 0)
			check(t, err)
			check(t, reopened.Truncate(2))
			checkFile(t, f, "/mapped", "a\x00")
			check(t, f.Close())

			f, err = Restore(snap)
			check(t, err)
			defer f.Close()
			n, err = f.Open("/mapped", 2, 0)
			check(t, err)
			defer n.Close()
			first, err = f.RestorePage(PageRef{Ino: ref.Ino})
			check(t, err)
			last, err = f.RestorePage(ref)
			check(t, err)
			check(t, n.Truncate(2*pageSize))
			if first[1] != 0 || last[0] != 0 {
				t.Fatal("regrowth exposed stale data from outside the file")
			}
			_, err = n.WriteAt([]byte("new"), pageSize)
			check(t, err)
			alias, err := n.SharedPage(pageSize)
			check(t, err)
			if last != alias || string(last[:3]) != "new" {
				t.Fatal("mapped page replaced after regrowth")
			}
		})
	}
}

func TestRenameAt2(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/a/sub", 0755))
	check(t, f.WriteFile("/a/sub/file", []byte("a"), 0600))
	check(t, f.WriteFile("/b", []byte("b"), 0600))
	a, err := f.Open("/a/sub/file", 0, 0)
	check(t, err)
	defer a.Close()
	b, err := f.Open("/b", 0, 0)
	check(t, err)
	defer b.Close()
	for _, tc := range []struct {
		dst   string
		flags uint32
		want  error
	}{
		{"/b", RenameExchange | RenameWhiteout, syscall.EINVAL},
		{"/b", RenameNoReplace, syscall.EEXIST},
		{"/missing", RenameExchange, syscall.ENOENT},
		{"/a/sub", RenameExchange, syscall.EINVAL},
	} {
		if err := f.RenameAt2("/a", tc.dst, tc.flags); !errors.Is(err, tc.want) {
			t.Fatalf("rename to %s with %d: %v", tc.dst, tc.flags, err)
		}
	}
	check(t, f.RenameAt2("/a", "/b", RenameExchange))
	checkFile(t, f, "/a", "b")
	checkFile(t, f, "/b/sub/file", "a")
	if a.Path() != "/b/sub/file" || b.Path() != "/a" {
		t.Fatal(a.Path(), b.Path())
	}
	check(t, f.RenameAt2("/a", "/moved", RenameWhiteout|RenameNoReplace))
	checkFile(t, f, "/moved", "b")
	n, err := f.Lookup("/a", false)
	check(t, err)
	if !n.Stat().Whiteout || n.Stat().Mode != 0020000 || b.Path() != "/moved" {
		t.Fatal(n.Stat(), b.Path())
	}
	if _, err := f.Open("/a", 0, 0); !errors.Is(err, syscall.ENXIO) {
		t.Fatal("open whiteout", err)
	}
}

func TestAppendThroughLookup(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.Mount(t.TempDir(), "/data", false))
	check(t, f.WriteFile("/data/file", []byte("abc"), 0600))
	n, err := f.Lookup("/data/file", true)
	check(t, err)
	check(t, n.SetAppend(true))
	var pos int64
	_, err = n.WriteAs([]byte("X"), &pos, false)
	check(t, err)
	if pos != 4 {
		t.Fatalf("append position = %d, want 4", pos)
	}
	checkFile(t, f, "/data/file", "abcX")
}
