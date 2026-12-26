package disk

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistence(t *testing.T) {
	for _, kind := range []string{"raw", "directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "disk")
			create := CreateFile
			open := func(s string) (Device, error) { return OpenFile(s, false) }
			if kind == "directory" {
				create = CreateDirectory
				open = OpenDirectory
			}
			d, e := create(path, 3*extentSize)
			if e != nil {
				t.Fatal(e)
			}
			block := make([]byte, 4096)
			if _, e = d.ReadAt(block, extentSize); e != nil || !bytes.Equal(block, make([]byte, 4096)) {
				t.Fatal("hole did not read zero", e)
			}
			marker := []byte("crossing extents")
			if _, e = d.WriteAt(marker, extentSize-4); e != nil {
				t.Fatal(e)
			}
			before, e := d.(SnapshotDevice).SnapshotSeal()
			if e != nil {
				t.Fatal(e)
			}
			if e = d.Close(); e != nil {
				t.Fatal(e)
			}
			d, e = open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer d.Close()
			now, e := d.(SnapshotDevice).SnapshotState()
			if e != nil || now != before {
				t.Fatalf("reopen changed snapshot %v %v: %v", before, now, e)
			}
			got := make([]byte, len(marker))
			if _, e = d.ReadAt(got, extentSize-4); e != nil || !bytes.Equal(got, marker) {
				t.Fatalf("marker %q: %v", got, e)
			}
			if e = d.WriteZeroes(extentSize-2, 6); e != nil {
				t.Fatal(e)
			}
			if _, e = d.ReadAt(got, extentSize-4); e != nil {
				t.Fatal(e)
			}
			clear(marker[2:8])
			if !bytes.Equal(got, marker) {
				t.Fatalf("zeroed %q", got)
			}
			now, e = d.(SnapshotDevice).SnapshotState()
			if e != nil || now.Gen != before.Gen+1 || now.Identity != before.Identity {
				t.Fatalf("generation: %v %v %v", now, before, e)
			}
			if e = d.Discard(extentSize, extentSize); e != nil {
				t.Fatal(e)
			}
			if e = d.Sync(); e != nil {
				t.Fatal(e)
			}
			if _, e = d.ReadAt(block, extentSize); e != nil || !bytes.Equal(block, make([]byte, 4096)) {
				t.Fatal("discard did not clear data")
			}
			if _, e = d.WriteAt(marker, d.Size()-2); !errors.Is(e, fs.ErrInvalid) {
				t.Fatal("out-of-range write", e)
			}
			if n, e := d.ReadAt(block, d.Size()-2); n != 2 || e != io.EOF {
				t.Fatal("short final read", n, e)
			}
			if _, e = create(path, extentSize); !errors.Is(e, fs.ErrExist) {
				t.Fatal("create replaced existing disk", e)
			}
		})
	}
}
func TestReadOnly(t *testing.T) {
	d := ReadOnlyBytes([]byte("Alpine"))
	if _, e := d.WriteAt(nil, 0); !errors.Is(e, fs.ErrPermission) {
		t.Fatal(e)
	}
	b := make([]byte, 8)
	if n, e := d.ReadAt(b, 0); n != 6 || e != io.EOF {
		t.Fatal(n, e)
	}
}

func TestDirectoryPreservesExistingFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "e0")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := CreateDirectory(dir, extentSize); !errors.Is(err, fs.ErrExist) {
		if d != nil {
			d.Close()
		}
		t.Fatalf("initialize nonempty directory: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "existing" {
		t.Fatalf("existing extent %q: %v", b, err)
	}
}

func TestExclusiveWriter(t *testing.T) {
	for _, kind := range []string{"raw", "directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "disk")
			create := CreateFile
			open := func(p string) (Device, error) { return OpenFile(p, false) }
			if kind == "directory" {
				create = CreateDirectory
				open = OpenDirectory
			}
			first, e := create(path, extentSize)
			if e != nil {
				t.Fatal(e)
			}
			if other, e := open(path); !errors.Is(e, ErrInUse) {
				if other != nil {
					other.Close()
				}
				t.Fatalf("second writer: %v", e)
			}
			first.Close()
			d, e := open(path)
			if e != nil {
				t.Fatal(e)
			}
			d.Close()
		})
	}
}

func TestRawExclusiveAcrossHardlinks(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "disk")
	d, e := CreateFile(original, 32768)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	alias := filepath.Join(dir, "alias")
	if e = os.Link(original, alias); e != nil {
		t.Skipf("hard links unavailable: %v", e)
	}
	if x, e := OpenFile(alias, false); !errors.Is(e, ErrInUse) {
		if x != nil {
			x.Close()
		}
		t.Fatalf("second writer via alias: %v", e)
	}
	ro, e := OpenFile(alias, true)
	if e != nil {
		t.Fatal(e)
	}
	defer ro.Close()
	if _, e = ro.ReadAt(make([]byte, 512), 0); e != nil {
		t.Fatal(e)
	}
}
func TestDirectoryExclusiveAcrossSymlink(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "device")
	d, e := CreateDirectory(original, 32768)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	alias := filepath.Join(dir, "link")
	if e = os.Symlink(original, alias); e != nil {
		t.Skipf("symlink unavailable: %v", e)
	}
	if x, e := OpenDirectory(alias); !errors.Is(e, ErrInUse) {
		if x != nil {
			x.Close()
		}
		t.Fatalf("second writer via symlink: %v", e)
	}
}

func TestRejectInvalidSize(t *testing.T) {
	for _, create := range []func(string, int64) (Device, error){CreateFile, CreateDirectory} {
		for _, size := range []int64{-512, 0, 1, 513} {
			p := filepath.Join(t.TempDir(), "disk")
			if _, err := create(p, size); !errors.Is(err, fs.ErrInvalid) {
				t.Fatal(size, err)
			}
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(size, err)
			}
		}
	}
}

func TestDirectoryRejectInvalidFormat(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geometry"), make([]byte, 16), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDirectory(dir); err == nil {
		t.Fatal("invalid disk accepted")
	}
}

func TestReadOnlySnapshot(t *testing.T) {
	data := []byte("original")
	d := ReadOnlyBytes(data).(SnapshotDevice)
	before, err := d.SnapshotSeal()
	if err != nil {
		t.Fatal(err)
	}
	data[0] = 'O'
	now, err := d.SnapshotState()
	if err != nil || before == now {
		t.Fatal(now, err)
	}
}
