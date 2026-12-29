package vfs

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/filelock"
)

// A read-only view keeps a single verified extent hot across all open files.
// Extents are ordered by logical file offset; sparse files can skip ranges.
type extentReader struct {
	disk  *store
	key   [32]byte
	pages map[int64][]byte
	group int64
}

type readExtents struct {
	reader *extentReader
	sums   [][32]byte
	starts map[int]int64
	last   int
	dense  bool
}

func (e *readExtents) group(i int) (int64, error) {
	if group, ok := e.starts[i]; ok {
		return group, nil
	}
	// Never use an unverified offset to infer a sparse hole.
	group, err := e.reader.load(e.sums[i])
	if err != nil {
		return 0, err
	}
	if e.starts == nil {
		e.starts = make(map[int]int64)
	}
	e.starts[i] = group
	return group, nil
}

func (e *readExtents) page(off int64) ([]byte, error) {
	want := off / extentSize
	i := e.last
	if e.dense {
		i = int(want)
	} else if start, ok := e.starts[i]; !ok || start != want {
		var err error
		i = sort.Search(len(e.sums), func(j int) bool {
			if err != nil {
				return true
			}
			var group int64
			group, err = e.group(j)
			return group >= want
		})
		if err != nil {
			return nil, err
		}
		if i == len(e.sums) || e.starts[i] != want {
			return nil, nil
		}
		e.last = i
	}
	group, err := e.reader.load(e.sums[i])
	if err != nil {
		return nil, err
	}
	if group != want {
		return nil, errors.New("misplaced filesystem extent")
	}
	return e.reader.pages[off], nil
}

func (r *extentReader) load(sum [32]byte) (int64, error) {
	if r.key == sum && r.pages != nil {
		return r.group, nil
	}
	b, err := os.ReadFile(r.disk.extent(sum))
	if err != nil {
		return 0, err
	}
	if len(b) == 0 || len(b)%(8+pageSize) != 0 || sha256.Sum256(b) != sum {
		return 0, errors.New("corrupt filesystem extent")
	}
	group := int64(binary.LittleEndian.Uint64(b)) / extentSize
	pages := make(map[int64][]byte, len(b)/(8+pageSize))
	for len(b) > 0 {
		base := int64(binary.LittleEndian.Uint64(b))
		if base < 0 || base%pageSize != 0 || base/extentSize != group || pages[base] != nil {
			return 0, errors.New("invalid filesystem extent offset")
		}
		pages[base] = b[8 : 8+pageSize : 8+pageSize]
		b = b[8+pageSize:]
	}
	r.key, r.pages, r.group = sum, pages, group
	return group, nil
}

// DiskBusy also detects read-only views. The caller holds the store
// lock so a new named container cannot open during the following change.
func DiskBusy(file string) (bool, error) {
	if running, err := DiskInUse(file); running || err != nil {
		return running, err
	}
	lock, err := os.Open(file + ".uglock")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer lock.Close()
	free, err := filelock.TryLease(lock)
	return !free, err
}

// ReadDisk attaches an existing, stopped disk to a fresh copy of its base.
// It never initializes storage, acquires a writer lock or flushes changes.
func (f *FS) ReadDisk(dir, platform string) error {
	file := filepath.Join(dir, "root.ugfs")
	lock, err := os.Open(file + ".uglock")
	if err != nil {
		return err
	}
	defer func() {
		if f.disk.lock != lock {
			lock.Close()
		}
	}()
	if held, err := filelock.TrySharedLease(lock); err != nil {
		return err
	} else if !held {
		return syscall.EBUSY
	}
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	img, err := decode(in)
	if err != nil {
		return err
	}
	if img.Disk.Platform != platform || img.Disk.Base != f.disk.Base {
		return errors.New("guest disk platform or base image mismatch")
	}
	if err = f.apply(img, false); err != nil {
		return err
	}
	f.disk.dir, f.disk.lock = dir, lock
	reader := &extentReader{disk: &f.disk}
	for _, n := range f.files {
		if refs := img.Nodes[n.Ino].Extents; len(refs) > 0 && n.extents == nil {
			n.extents = &readExtents{reader: reader, sums: refs, dense: n.Size > 0 && (n.Size-1)/extentSize+1 == int64(len(refs))}
		}
	}
	return nil
}

// ReadVolume intentionally skips initialization, seeding and usage writes.
func (f *FS) ReadVolume(dir, guest string) error {
	root, err := os.OpenRoot(filepath.Join(dir, "data"))
	if err != nil {
		return err
	}
	m := &mount{root: root, readonly: true, owners: filepath.Join(dir, "owners")}
	return f.mount(guest, m, nil, func() error { return nil })
}
