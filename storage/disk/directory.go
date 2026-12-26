package disk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const extentSize int64 = 8 << 20

type directory struct {
	lock    *os.File
	gen     generation
	mu      sync.Mutex
	path    string
	size    int64
	closed  bool
	handles map[int64]*os.File
}

func (d *directory) extentPath(i int64) string {
	return filepath.Join(d.path, "e"+strconv.FormatInt(i, 10))
}
func (d *directory) Size() int64  { return d.size }
func (*directory) ReadOnly() bool { return false }
func (d *directory) open(i int64, create bool) (*os.File, error) {
	if f := d.handles[i]; f != nil {
		return f, nil
	}
	if len(d.handles) >= 64 {
		for j, f := range d.handles {
			if e := f.Sync(); e != nil {
				return nil, e
			}
			e := f.Close()
			delete(d.handles, j)
			if e != nil {
				return nil, e
			}
			break
		}
	}
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, e := os.OpenFile(d.extentPath(i), flags, 0600)
	if !create && errors.Is(e, fs.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	d.handles[i] = f
	return f, nil
}
func (d *directory) transfer(b []byte, off int64, write bool) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, fs.ErrClosed
	}
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if len(b) == 0 {
		return 0, nil
	}
	if write {
		if e := checkRange(d.size, off, int64(len(b))); e != nil {
			return 0, e
		}
		if e := d.gen.write(); e != nil {
			return 0, e
		}
	}
	n := 0
	for n < len(b) && off < d.size {
		i, at := off/extentSize, off%extentSize
		k := int(min(int64(len(b)-n), extentSize-at, d.size-off))
		p := b[n : n+k]
		f, e := d.open(i, write)
		if e != nil {
			return n, e
		}
		if write {
			written, e := f.WriteAt(p, at)
			if e != nil {
				return n + written, e
			}
		} else if f == nil {
			clear(p)
		} else {
			got, e := f.ReadAt(p, at)
			if e != nil && e != io.EOF {
				return n + got, e
			}
			clear(p[got:])
		}
		off += int64(k)
		n += k
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}
func (d *directory) ReadAt(b []byte, off int64) (int, error)  { return d.transfer(b, off, false) }
func (d *directory) WriteAt(b []byte, off int64) (int, error) { return d.transfer(b, off, true) }
func (d *directory) Sync() error                              { d.mu.Lock(); defer d.mu.Unlock(); return d.syncLocked() }
func (d *directory) syncLocked() error {
	if d.closed {
		return fs.ErrClosed
	}
	for _, f := range d.handles {
		if e := f.Sync(); e != nil {
			return e
		}
	}
	return syncDir(d.path)
}
func (d *directory) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	var err error
	for _, f := range d.handles {
		err = errors.Join(err, f.Close())
	}
	d.handles = nil
	if d.lock != nil {
		err = errors.Join(err, d.lock.Close())
		d.lock = nil
	}
	return err
}
func (d *directory) Discard(off, n int64) error { return d.WriteZeroes(off, n) }
func (d *directory) WriteZeroes(off, n int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return fs.ErrClosed
	}
	if e := checkRange(d.size, off, n); e != nil {
		return e
	}
	if n > 0 {
		if e := d.gen.write(); e != nil {
			return e
		}
	}
	for n > 0 {
		i, at := off/extentSize, off%extentSize
		eff := min(extentSize, d.size-i*extentSize)
		k := min(n, eff-at)
		if at == 0 && k == eff {
			if f := d.handles[i]; f != nil {
				delete(d.handles, i)
				if e := f.Close(); e != nil {
					return e
				}
			}
			e := os.Remove(d.extentPath(i))
			if e != nil && !errors.Is(e, fs.ErrNotExist) {
				return e
			}
		} else {
			f, e := d.open(i, false)
			if e != nil {
				return e
			}
			if f != nil {
				st, e := f.Stat()
				if e != nil {
					return e
				}
				existing := min(k, st.Size()-at)
				if existing > 0 {
					if e := zeroRange(f, at, existing); e != nil {
						return fmt.Errorf("zero extent %d: %w", i, e)
					}
				}
			}
		}
		n -= k
		off += k
	}
	return nil
}

const directoryMagic = "UGDIR\x00\x01\x00"

func OpenDirectory(path string) (Device, error) {
	return openDirectory(path, 0)
}

// CreateDirectory initializes a new or empty directory with 8 MiB extents.
func CreateDirectory(path string, size int64) (Device, error) {
	if size <= 0 || size%512 != 0 {
		return nil, fs.ErrInvalid
	}
	return openDirectory(path, size)
}

func openDirectory(path string, size int64) (dev Device, err error) {
	if path == "" {
		return nil, fs.ErrInvalid
	}
	path = filepath.Clean(path)
	if resolved, e := diskPath(path); e == nil {
		path = resolved
	} else if size == 0 || !errors.Is(e, fs.ErrNotExist) {
		return nil, e
	}
	lock, err := lockWriter(path, false)
	if err != nil {
		if size > 0 && errors.Is(err, ErrInUse) {
			return nil, errors.Join(fs.ErrExist, err)
		}
		return nil, err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	meta := filepath.Join(path, "geometry")
	if size > 0 {
		err = os.Mkdir(path, 0700)
		if errors.Is(err, fs.ErrExist) {
			items, e := os.ReadDir(path)
			if e != nil {
				return nil, e
			}
			if len(items) > 0 {
				return nil, fs.ErrExist
			}
		} else if err != nil {
			return nil, err
		}
		var b [16]byte
		copy(b[:], directoryMagic)
		binary.LittleEndian.PutUint64(b[8:], uint64(size))
		f, e := os.OpenFile(meta, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		_, e = f.Write(b[:])
		if e == nil {
			e = f.Sync()
		}
		if e = errors.Join(e, f.Close()); e != nil {
			os.Remove(meta)
			return nil, e
		}
	} else {
		b, e := os.ReadFile(meta)
		if e != nil {
			return nil, e
		}
		if len(b) != 16 || string(b[:8]) != directoryMagic {
			return nil, errors.New("invalid directory disk format")
		}
		size = int64(binary.LittleEndian.Uint64(b[8:]))
		if size <= 0 || size%512 != 0 {
			return nil, errors.New("invalid directory disk size")
		}
	}
	gen, err := openGeneration(filepath.Join(path, ".ugstate"))
	if err != nil {
		return nil, err
	}
	return &directory{path: path, lock: lock, size: size, gen: gen, handles: make(map[int64]*os.File)}, nil
}
