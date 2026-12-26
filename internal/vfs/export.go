package vfs

import (
	"archive/tar"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// WriteTar exports the backing tree in stable path order. Live mounts are
// views over this tree and never supply files to an image.
func (f *FS) WriteTar(w io.Writer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	tw := tar.NewWriter(w)
	links := make(map[uint64]string)
	buf := make([]byte, 64<<10)
	for _, name := range slices.Sorted(maps.Keys(f.files)) {
		n := f.files[name]
		if n.Whiteout || strings.HasPrefix(name, tempRoot) {
			continue
		}
		h := tar.Header{
			Name: strings.TrimPrefix(name, "/"), Mode: int64(n.Mode & 07777),
			Uid: int(n.UID), Gid: int(n.GID), ModTime: time.Unix(0, n.Mtime),
		}
		switch n.Mode & TypeMask {
		case Directory:
			h.Typeflag = tar.TypeDir
			if name == "/" {
				h.Name = "."
			}
			h.Name += "/"
		case Symlink:
			h.Typeflag, h.Linkname = tar.TypeSymlink, string(n.data)
		case Regular:
			h.Typeflag, h.Size = tar.TypeReg, n.Size
		case FIFO:
			h.Typeflag = tar.TypeFifo
		default:
			continue
		}
		if h.Typeflag != tar.TypeDir && n.Nlink > 1 {
			if target, ok := links[n.Ino]; ok {
				h.Typeflag, h.Linkname, h.Size = tar.TypeLink, target, 0
			} else {
				links[n.Ino] = h.Name
			}
		}
		if err := tw.WriteHeader(&h); err != nil {
			return err
		}
		if h.Size != 0 {
			if _, err := io.CopyBuffer(tw, io.NewSectionReader(n, 0, h.Size), buf); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}
