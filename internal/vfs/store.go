package vfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

type identity struct {
	Platform   string
	Base       [32]byte
	ID         [16]byte
	Generation uint64
}

type store struct {
	identity
	path, dir     string
	lock          *os.File
	current, next extentIndex
}

type fileRecord struct {
	backing *readExtents
	Attrs   FileAttrs
	Info
	Xattrs     map[string][]byte
	Original   bool
	Linkable   bool
	RootOrphan bool
	BaseSize   int64
	Data       []byte
	Pages      map[int64][]byte
	Holes      map[int64]bool
	Extents    [][32]byte
	Quota      *quotaState
}
type image struct {
	RootFSSize       int64
	RootReservations map[uint64][]quotaExtent
	Views            map[uint64][]*GuestMount
	Detached         map[uint64]detachedMounts
	Guests           []*GuestMount
	MountID          uint64
	Disk             identity
	Next             uint64
	Files            map[string]uint64
	Nodes            map[uint64]fileRecord
}

const signature = "UGFS\x02"

func (f *FS) encode(w io.Writer, disk identity, snapshot bool) error {
	// A snapshot is self-contained. A disk flush may retire an unlinked
	// inode's extents while its open descriptors still need their contents.
	if snapshot {
		for _, n := range f.files {
			if err := n.materialize(); err != nil {
				return err
			}
		}
	}
	for n := range f.opened {
		if n.host == nil && (snapshot || n.inode.Nlink == 0) {
			if err := n.inode.materialize(); err != nil {
				return err
			}
		}
	}
	for n := range f.shared {
		if snapshot || n.Nlink == 0 {
			if err := n.materialize(); err != nil {
				return err
			}
		}
	}
	i := image{Disk: disk, Next: f.next, Files: map[string]uint64{}, Nodes: map[uint64]fileRecord{}, RootFSSize: f.rootSize()}
	if snapshot {
		i.Guests, i.MountID = f.guests, f.mountID
		i.Views = map[uint64][]*GuestMount{}
		i.Detached = map[uint64]detachedMounts{}
		for id, v := range f.views {
			if len(v.detached) != 0 {
				i.Detached[id] = make(detachedMounts)
				for m := range v.detached {
					i.Detached[id][m] = make(map[uint64]string)
				}
			}
			if id != 0 {
				i.Views[id] = v.guests
			}
		}
	}
	save := func(n *inode) {
		rec := fileRecord{backing: n.extents, Info: n.Info, Original: n.original, BaseSize: int64(len(n.data)), Data: n.data, Pages: n.pages}
		rec.Xattrs, rec.Attrs = n.xattrs, n.attrs
		rec.Linkable = n.linkable
		rec.RootOrphan = n.rootOrphan
		rec.Holes = n.holes
		rec.Quota = n.quota
		if q := f.rootQuota; q != nil && len(q.Allocated[n.Ino]) != 0 {
			if n.Nlink == 0 || len(f.shared[n]) != 0 || q.chargedBytes(n.Ino) != uint64(n.allocatedPages())*pageSize {
				if i.RootReservations == nil {
					i.RootReservations = make(map[uint64][]quotaExtent)
				}
				i.RootReservations[n.Ino] = q.Allocated[n.Ino]
			}
		}
		if !snapshot {
			if n.original {
				rec.Data = nil
			}
			if refs := f.disk.current.byInode[n.Ino]; len(refs) != 0 {
				rec.Extents, rec.Pages = refs, nil
			}
			// A machine snapshot needs live mappings past EOF. A disk image
			// must omit them, including unused bytes of a partial last page.
			cloned := false
			for off, page := range rec.Pages {
				if n.Size-off >= pageSize {
					continue
				}
				if !cloned {
					rec.Pages = maps.Clone(n.pages)
					cloned = true
				}
				if off >= n.Size {
					delete(rec.Pages, off)
				} else {
					rec.Pages[off] = bytes.Clone(page)
					clear(rec.Pages[off][n.Size-off:])
				}
			}
		}
		i.Nodes[n.Ino] = rec
	}
	for path, n := range f.files {
		if !snapshot && (strings.HasPrefix(path, tempRoot) || strings.HasPrefix(path, "/dev/shm/") || n.Mode&TypeMask == 0020000 && !n.original) {
			continue
		}
		i.Files[path] = n.Ino
		save(n)
	}
	if snapshot {
		for n := range f.shared {
			save(n)
		}
		for n := range f.opened {
			if n.host == nil {
				save(n.inode)
				if paths := i.Detached[n.fs.namespace][n.guest]; paths != nil {
					paths[n.inode.Ino] = n.name
				}
			}
		}
	}
	if !snapshot && f.disk.dir != "" {
		if err := f.disk.saveExtents(&i); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, signature); err != nil {
		return err
	}
	return gob.NewEncoder(w).Encode(i)
}

func decode(r io.Reader) (*image, error) {
	header := make([]byte, len(signature))
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if string(header) != signature {
		return nil, errors.New("invalid guest filesystem")
	}
	var img image
	if err := gob.NewDecoder(r).Decode(&img); err != nil {
		return nil, err
	}
	return &img, nil
}

func (f *FS) apply(img *image, snapshot bool) error {
	base := map[uint64]*inode{}
	if !snapshot {
		for _, n := range f.files {
			base[n.Ino] = n
		}
	}
	files := make(map[string]*inode, len(img.Files))
	nodes := make(map[uint64]*inode, len(img.Nodes))
	for id, r := range img.Nodes {
		if !snapshot && r.Original {
			if base[id] == nil || r.BaseSize < 0 || r.BaseSize > int64(len(base[id].data)) {
				return errors.New("missing base inode")
			}
			r.Data = base[id].data[:r.BaseSize]
		}
		if id != r.Ino || r.Ino > img.Next || int64(len(r.Data)) != r.BaseSize || r.BaseSize > r.Size {
			return errors.New("invalid guest inode")
		}
		for off, p := range r.Pages {
			if off < 0 || !snapshot && off >= r.Size || off%pageSize != 0 || len(p) != pageSize {
				return errors.New("invalid guest page")
			}
		}
		nodes[id] = &inode{quota: r.Quota, Info: r.Info, xattrs: r.Xattrs, attrs: r.Attrs, data: r.Data, pages: r.Pages, extents: r.backing, holes: r.Holes, original: r.Original, linkable: r.Linkable, rootOrphan: r.RootOrphan}
	}
	for name, id := range img.Files {
		if nodes[id] == nil || !path.IsAbs(name) || path.Clean(name) != name {
			return errors.New("dangling guest inode")
		}
		files[name] = nodes[id]
	}
	if files["/"] == nil || files["/"].Mode&TypeMask != Directory {
		return errors.New("missing guest root")
	}
	for name, n := range files {
		dir := entryParent(name)
		if dir == "" {
			continue
		}
		parent := files[dir]
		if parent == nil || parent.Mode&TypeMask != Directory {
			return errors.New("invalid guest parent directory")
		}
		parent.addChild(name, n)
	}
	f.files, f.next = files, img.Next
	f.guests, f.mountID = img.Guests, img.MountID
	for id, mounts := range img.Views {
		if id != 0 {
			f.views[id] = &FS{volume: f.volume, namespace: id, guests: mounts}
		}
	}
	if snapshot {
		for id, mounts := range img.Detached {
			if f.views[id] == nil {
				return errors.New("missing detached mount namespace")
			}
			f.views[id].detached = mounts
		}
		for _, n := range files {
			delete(nodes, n.Ino)
		}
		f.orphans = nodes
	}
	if img.RootFSSize > 0 {
		f.loadRootQuota(img.RootFSSize, img.RootReservations)
	}
	f.disk.identity = img.Disk
	f.dirty = false
	return nil
}

// DiskInUse probes the writer lock without creating a lock file.
func DiskInUse(file string) (bool, error) {
	if resolved, err := filepath.EvalSymlinks(file); err == nil {
		file = resolved
	}
	busy, err := diskInUse(file + ".uglock")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return busy, err
}

func (f *FS) Persist(file, dir string) error {
	return f.PersistPlatform(file, dir, "")
}

func (f *FS) PersistPlatform(file, dir, platform string) error {
	return f.OpenDisk(context.Background(), file, dir, platform, false)
}

func (f *FS) OpenDisk(ctx context.Context, file, dir, platform string, lazy bool) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disk.Platform != "" && f.disk.Platform != platform {
		return errors.New("guest disk platform mismatch")
	}
	f.disk.Platform = platform
	if file != "" && dir != "" {
		return syscall.EINVAL
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		file = filepath.Join(dir, "root.ugfs")
	}
	if file == "" {
		return nil
	}
	if f.disk.lock != nil {
		return syscall.EBUSY
	}
	file, err = filepath.Abs(file)
	if err != nil {
		return err
	}
	if resolved, e := filepath.EvalSymlinks(file); e == nil {
		file = resolved
	}
	lock, err := lockDisk(file + ".uglock")
	if err != nil {
		return fmt.Errorf("cannot lock guest disk %s: %w", file, err)
	}
	old := f.disk
	defer func() {
		if err != nil {
			lock.Close()
			f.disk = old
		}
	}()
	f.disk.lock = lock
	if dir != "" {
		f.disk.dir = filepath.Dir(file)
	}
	r, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) && f.disk.ID == [16]byte{} {
		rand.Read(f.disk.ID[:])
		f.disk.path = file
		f.dirty = true
		return f.sync()
	}
	if err != nil {
		return err
	}
	defer r.Close()
	img, err := decode(r)
	if err != nil {
		return err
	}
	if img.Disk.Platform != platform {
		return errors.New("guest disk platform mismatch")
	}
	if err = f.disk.loadExtents(ctx, img, lazy); err != nil {
		return err
	}
	if f.disk.ID != [16]byte{} {
		if img.Disk != f.disk.identity {
			return errors.New("guest disk generation mismatch")
		}
		// Restored memory can have changes made before reattaching the disk.
		f.disk.current.byInode = nil
	} else {
		if img.Disk.Base != f.disk.Base {
			return errors.New("root filesystem mismatch: use the original image or a new guest disk")
		}
		if err = f.apply(img, false); err != nil {
			return err
		}
	}
	f.disk.path = file
	return nil
}

func (f *FS) sync() error {
	f.checkShared()
	if f.disk.path == "" || !f.dirty {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.disk.path), ".ugfs-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	disk := f.disk.identity
	disk.Generation++
	err = f.encode(tmp, disk, false)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), f.disk.path); err != nil {
		return err
	}
	for sum := range f.disk.current.parts {
		if !f.disk.next.parts[sum] {
			os.Remove(f.disk.extent(sum))
		}
	}
	f.disk.current, f.disk.next = f.disk.next, extentIndex{}
	f.disk.identity = disk
	f.dirty = false
	return nil
}

func (f *FS) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sync()
}

// AbortOpen leaves the last saved disk generation intact when VM setup
// fails. Close still owns the disk lock and all opened handles.
func (f *FS) AbortOpen() {
	f.mu.Lock()
	f.disk.path = ""
	f.mu.Unlock()
}

func (f *FS) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.sync()
	for n := range f.opened {
		if e := n.closeHost(); e != nil {
			err = errors.Join(err, e)
		}
		n.closed = true
	}
	clear(f.opened)
	for _, v := range f.views {
		if len(v.detached) != 0 {
			f.discardTempRoots()
			break
		}
	}
	for _, m := range f.mounts {
		err = errors.Join(err, m.release())
	}
	clear(f.mounts)
	if f.disk.lock != nil {
		err = errors.Join(err, f.disk.lock.Close())
		f.disk.lock = nil
		f.disk.path = ""
	}
	return err
}

func (f *FS) Snapshot() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.sync(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := f.encode(&b, f.disk.identity, true); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func Restore(data []byte) (*FS, error) {
	img, err := decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	f := New()
	if err = f.apply(img, true); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *FS) Reopen(name string, ino uint64, flags int) (*Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	flags &^= oCreate | oExcl | oTrunc
	if ino>>63 == 0 {
		guest := f.guestAt(name)
		backing := guest.backing(name)
		i := f.files[backing]
		if i == nil || i.Ino != ino {
			for m, paths := range f.detached {
				if !below(name, m.Target) {
					continue
				}
				p := m.backing(name)
				old := f.files[p]
				if (old == nil || old.Ino != ino) && paths[ino] != "" {
					// A rename or unlink may have invalidated the open path.
					p, old = paths[ino], f.orphans[ino]
					if old == nil {
						old = f.files[p]
					}
				}
				if old != nil && old.Ino == ino {
					guest, backing, i = m, p, old
					break
				}
			}
		}
		if i == nil || i.Ino != ino {
			i = f.orphans[ino]
			if i == nil && name == "" {
				for open := range f.opened {
					if open.inode.Ino == ino {
						i, backing, guest = open.inode, open.name, open.guest
						break
					}
				}
			}
			if i == nil {
				for current, v := range f.files {
					if v.Ino == ino {
						i = v
						// A directory has a unique path even if an older
						// snapshot recorded its name before a rename.
						if v.Mode&TypeMask == Directory || name == "" {
							backing = current
							guest = f.directoryMount(name, current, guest)
						}
						break
					}
				}
			}
		}
		if i == nil {
			return nil, syscall.ESTALE
		}
		n := &Node{fs: f, inode: i, flags: flags, guest: guest}
		n.setBacking(backing)
		f.opened[n] = true
		return n, nil
	}
	n, err := f.As(0, 0, false).open(name, flags, 0)
	if err != nil {
		return nil, err
	}
	if n.inode.Ino != ino {
		delete(f.opened, n)
		n.closeHost()
		return nil, syscall.ESTALE
	}
	return n, nil
}
