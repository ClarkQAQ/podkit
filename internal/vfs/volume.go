package vfs

import (
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/filelock"
)

// MountVolume seeds a new named volume exactly once, before exposing its
// data directory. A failed copy leaves the next start free to retry.
func (f *FS) MountVolume(dir, guest string, readonly, nocopy bool) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data := filepath.Join(dir, "data")
	owners := filepath.Join(dir, "owners")
	if err := filelock.WithStore(dir, os.O_RDWR|os.O_CREATE, func() error {
		if _, err := os.Stat(data); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(owners, 0700); err != nil {
			return err
		}
		stage, err := os.MkdirTemp(dir, ".init-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if err := os.Chmod(stage, 0755); err != nil {
			return err
		}
		if !nocopy {
			if err := f.seedVolume(stage, guest, owners); err != nil {
				return err
			}
		}
		return os.Rename(stage, data)
	}); err != nil {
		return err
	}
	return f.mount(data, guest, readonly, owners)
}

func (f *FS) seedVolume(dir, guest, owners string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, err := f.resolve(guest, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if src.inode.Mode&TypeMask != Directory {
		return syscall.ENOTDIR
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	m := mount{root: root, owners: owners}
	links := map[uint64]string{}
	buf := make([]byte, 64<<10)
	for _, name := range slices.Sorted(maps.Keys(f.files)) {
		if !below(name, src.name) {
			continue
		}
		n := f.files[name]
		rel := filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(name, src.name), "/"))
		if rel == "" {
			rel = "."
		}
		mode := os.FileMode(n.Mode & 0777)
		switch n.Mode & TypeMask {
		case Directory:
			if rel != "." {
				if err := root.Mkdir(rel, 0700); err != nil {
					return err
				}
			}
			err = root.Chmod(rel, mode|0700)
		case Symlink:
			err = root.Symlink(string(n.data), rel)
		case Regular:
			if first, ok := links[n.Ino]; ok {
				err = root.Link(first, rel)
			} else {
				file, e := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
				if e != nil {
					return e
				}
				_, err = io.CopyBuffer(file, io.NewSectionReader(n, 0, n.Size), buf)
				err = errors.Join(err, file.Close())
				links[n.Ino] = rel
			}
		default:
			continue
		}
		if err != nil {
			return err
		}
		if err := m.setOwnerAt(rel, n.UID, n.GID); err != nil {
			return err
		}
	}
	return nil
}

// A guest chown must survive renames and hard links without changing the
// host account that owns a rootless volume. Metadata lives outside data/.
func (m *mount) ownerPath(ino uint64) string {
	return filepath.Join(m.owners, strconv.FormatUint(ino, 16))
}

func (m *mount) setOwnerAt(rel string, uid, gid uint32) error {
	if m.owners == "" || uid == 0 && gid == 0 {
		return nil
	}
	info, err := m.root.Lstat(rel)
	if err != nil {
		return err
	}
	return m.setOwner(m.infoAt(rel, info).Ino, uid, gid)
}

func (m *mount) infoAt(rel string, fi os.FileInfo) Info {
	return m.infoIn(m.root, rel, fi)
}

func (m *mount) infoIn(root *os.Root, rel string, fi os.FileInfo) Info {
	// Windows exposes the stable file index through a handle, not Lstat.
	if runtime.GOOS == "windows" && (m.owners != "" || root != m.root && rel == ".") && fi.Mode()&os.ModeSymlink == 0 {
		if f, err := root.Open(rel); err == nil {
			defer f.Close()
			return m.info(fi, f)
		}
	}
	return m.info(fi, nil)
}

func (m *mount) info(fi os.FileInfo, file *os.File) Info {
	info := hostInfo(fi, file)
	if m.owners != "" {
		info.UID, info.GID = 0, 0
		if b, err := os.ReadFile(m.ownerPath(info.Ino)); err == nil && len(b) == 8 {
			info.UID = binary.LittleEndian.Uint32(b)
			info.GID = binary.LittleEndian.Uint32(b[4:])
		}
	}
	return info
}

func (m *mount) setOwner(ino uint64, uid, gid uint32) error {
	file, err := os.CreateTemp(m.owners, ".owner-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	var data [8]byte
	binary.LittleEndian.PutUint32(data[:], uid)
	binary.LittleEndian.PutUint32(data[4:], gid)
	_, err = file.Write(data[:])
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), m.ownerPath(ino))
}

func (m *mount) forget(i *inode) {
	if m.owners != "" && i != nil && (i.Nlink <= 1 || i.Mode&TypeMask == Directory) {
		os.Remove(m.ownerPath(i.Ino))
	}
}
