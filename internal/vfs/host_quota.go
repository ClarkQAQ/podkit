package vfs

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/internal/filelock"
)

type hostUsage struct {
	limit, used, checked int64
	lastIno              uint64
	lastSize             int64
}

const usageBytes = 32

func (n *Node) IsHost() bool { return n.host != nil }

// HostUsage returns the limit and logical bytes used by this host mount.
// An unbounded mount needs no directory scan.
func (n *Node) HostUsage() (limit, used int64, err error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.host == nil {
		return 0, 0, nil
	}
	m := n.host
	err = m.withUsage(false, func() error {
		limit, used = m.usage.limit, m.usage.used
		return nil
	})
	return
}

func (m *mount) scanUsage() error {
	if m.usage.limit == 0 {
		return nil
	}
	return m.measureUsage()
}

func (m *mount) measureUsage() error {
	seen := make(map[uint64]bool)
	var total int64
	err := fs.WalkDir(m.root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		fi, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !fi.Mode().IsRegular() {
			return err
		}
		info := hostInfo(fi, nil)
		if runtime.GOOS == "windows" {
			info = m.infoAt(filepath.FromSlash(path), fi)
		}
		if info.Nlink > 1 {
			if seen[info.Ino] {
				return nil
			}
			seen[info.Ino] = true
		}
		if info.Size > math.MaxInt64-total {
			return syscall.EOVERFLOW
		}
		total += info.Size
		return nil
	})
	if err == nil {
		m.usage.used = total
		m.usage.checked = time.Now().UnixNano()
		m.usage.lastIno, m.usage.lastSize = 0, 0
	}
	return err
}

func (m *mount) loadLimit(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "size"))
	m.usage = hostUsage{}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	limit, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || limit < 0 {
		return syscall.EINVAL
	}
	m.usage.limit = limit
	return nil
}

func (m *mount) saveUsage(dir string) error {
	q := &m.usage
	if q.limit == 0 || q.checked == 0 {
		return nil
	}
	var data [usageBytes]byte
	binary.LittleEndian.PutUint64(data[:], uint64(q.used))
	binary.LittleEndian.PutUint64(data[8:], uint64(q.checked))
	binary.LittleEndian.PutUint64(data[16:], q.lastIno)
	binary.LittleEndian.PutUint64(data[24:], uint64(q.lastSize))
	return os.WriteFile(filepath.Join(dir, "usage"), data[:], 0600)
}

// Callers hold the filesystem lock. A bind mount has a local counter.
// A named volume shares one counter and one scan deadline across processes.
func (m *mount) withUsage(change bool, fn func() error) error {
	q := &m.usage
	if m.owners == "" {
		if q.limit > 0 && q.stale() {
			if err := m.scanUsage(); err != nil {
				return err
			}
		}
		return fn()
	}
	dir := filepath.Dir(m.owners)
	return filelock.WithStore(dir, os.O_RDWR, func() error {
		if err := m.loadLimit(dir); err != nil {
			return err
		}
		if q.limit == 0 {
			return fn()
		}
		path := filepath.Join(dir, "usage")
		buf, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if len(buf) == usageBytes {
			q.used = int64(binary.LittleEndian.Uint64(buf))
			q.checked = int64(binary.LittleEndian.Uint64(buf[8:]))
			q.lastIno = binary.LittleEndian.Uint64(buf[16:])
			q.lastSize = int64(binary.LittleEndian.Uint64(buf[24:]))
		}
		scan := q.stale()
		if scan {
			if err := m.scanUsage(); err != nil {
				return err
			}
		}
		// If the writer exits before publishing the new total, the next
		// process will recover by counting the files under data/ again.
		if change && err == nil {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		err = fn()
		if change || scan {
			if saveErr := m.saveUsage(dir); saveErr != nil {
				return errors.Join(err, saveErr)
			}
		}
		return err
	})
}

func (q *hostUsage) stale() bool {
	now := time.Now().UnixNano()
	return q.used < 0 || q.checked <= 0 || q.checked > now || now-q.checked >= int64(time.Second)
}

func (q *hostUsage) free() int64 {
	return max(0, q.limit-q.used)
}

func (q *hostUsage) resize(old Info, size int64) {
	// Remember one fully charged file so repeated truncate/write cycles
	// need no scan. Appending to an unobserved host write only charges
	// the new bytes and cannot establish a known total for that file.
	known := max(old.Ctime, old.Mtime) < q.checked
	if old.Ino == q.lastIno {
		known = old.Size == q.lastSize
	}
	if size < old.Size && (old.Nlink != 1 || !known || old.Size > q.used) {
		q.checked = 0
		return
	}
	q.used += size - old.Size
	q.lastIno, q.lastSize = 0, 0
	if old.Nlink == 1 && size > 0 && (old.Size == 0 || known) {
		q.lastIno, q.lastSize = old.Ino, size
	}
}

func (n *Node) hostSize(file *os.File) (Info, error) {
	if file != nil {
		fi, err := file.Stat()
		if err != nil {
			return Info{}, err
		}
		return hostInfo(fi, file), nil
	}
	fi, err := n.host.root.Lstat(n.relative())
	if errors.Is(err, fs.ErrNotExist) {
		return Info{}, nil
	}
	if err != nil {
		return Info{}, err
	}
	return n.host.infoAt(n.relative(), fi), nil
}

func (n *Node) resizeHost(file *os.File, size int64, fn func() error) error {
	return n.host.withUsage(true, func() error {
		q := &n.host.usage
		if q.limit == 0 {
			return fn()
		}
		old, err := n.hostSize(file)
		if err != nil {
			return err
		}
		// The path was resolved before taking the shared volume lock.
		// A replacement symlink would make a truncating open follow a
		// different target than the one we are charging.
		if old.Mode&TypeMask == Symlink && (n.inode == nil || n.inode.Mode&TypeMask != Symlink) {
			return syscall.ESTALE
		}
		if old.Mode != 0 && old.Mode&TypeMask != Regular {
			return fn()
		}
		if size-old.Size > q.free() {
			return syscall.ENOSPC
		}
		if err := fn(); err != nil {
			q.checked = 0
			return err
		}
		q.resize(old, size)
		return nil
	})
}

func (n *Node) writeHostFile(data []byte, mode uint32) error {
	return n.resizeHost(nil, int64(len(data)), func() error {
		return n.host.root.WriteFile(n.relative(), data, os.FileMode(mode&0777))
	})
}

func (n *Node) truncateHost(file *os.File, size int64) error {
	return n.resizeHost(file, size, func() error { return file.Truncate(size) })
}

func (n *Node) writeHost(file *os.File, data []byte, pos *int64) (int, error) {
	var count int
	err := n.host.withUsage(true, func() error {
		q := &n.host.usage
		off := *pos
		var old Info
		var err error
		full := len(data)
		if q.limit > 0 {
			old, err = n.hostSize(file)
			if err != nil {
				return err
			}
			if n.flags&oAppend != 0 {
				off = old.Size
			}
			end := old.Size + min(math.MaxInt64-old.Size, q.free())
			if off >= end {
				return syscall.ENOSPC
			}
			data = data[:min(int64(len(data)), end-off)]
		}
		if n.flags&oAppend != 0 {
			count, err = appendHost(file, data)
			if count > 0 {
				end, seekErr := file.Seek(0, io.SeekCurrent)
				if seekErr != nil {
					q.checked = 0
					return seekErr
				}
				*pos = end
			}
		} else {
			count, err = file.WriteAt(data, off)
			*pos += int64(count)
		}
		if q.limit > 0 && count > 0 {
			q.resize(old, max(old.Size, off+int64(count)))
		}
		if err == nil && len(data) < full {
			return syscall.ENOSPC
		}
		return err
	})
	return count, err
}
