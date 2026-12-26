package vfs

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"path"
	"syscall"
)

type unpackedTar struct {
	io.Reader
	digest <-chan [sha256.Size]byte
}

var unpackArchive func(io.Reader) *unpackedTar

func Load(r io.Reader) (*FS, error) {
	if r == nil {
		return nil, syscall.EINVAL
	}
	if unpackArchive != nil {
		if archive := unpackArchive(r); archive != nil {
			f, err := loadTar(archive)
			if err == nil {
				f.disk.Base = <-archive.digest
			}
			return f, err
		}
	}
	in := bufio.NewReader(r)
	sig, err := in.Peek(2)
	if err != nil {
		return nil, err
	}
	r = in
	if sig[0] == 0x1f && sig[1] == 0x8b {
		z, err := gzip.NewReader(in)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		r = z
	}
	hash := sha256.New()
	f, err := loadTar(io.TeeReader(r, hash))
	if err == nil {
		copy(f.disk.Base[:], hash.Sum(nil))
	}
	return f, err
}

func loadTar(body io.Reader) (*FS, error) {
	f := New()
	t := tar.NewReader(body)
	links := map[string]string{}
	dirtimes := map[*inode]int64{}
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Join("/", h.Name)
		if err = f.MkdirAll(path.Dir(name), 0755); err != nil {
			return nil, err
		}
		if name != "/" {
			parent, err := f.resolve(path.Dir(name), true)
			if err != nil {
				return nil, err
			}
			name = path.Join(parent.name, path.Base(name))
		}
		mode := uint32(h.Mode) & 07777
		var b []byte
		switch h.Typeflag {
		case tar.TypeReg:
			mode |= Regular
			if h.Size >= 0 && h.Size <= 16<<20 {
				b = make([]byte, h.Size)
				_, err = io.ReadFull(t, b)
			} else {
				b, err = io.ReadAll(t)
			}
			if err != nil {
				return nil, err
			}
		case tar.TypeDir:
			mode |= Directory
		case tar.TypeSymlink:
			mode |= Symlink
			b = []byte(h.Linkname)
		case tar.TypeLink:
			links[name] = path.Join("/", h.Linkname)
			continue
		case tar.TypeFifo:
			mode |= 0010000
		case tar.TypeBlock:
			mode |= 0060000
		case tar.TypeChar:
			mode |= 0020000
		default:
			continue
		}
		n := f.files[name]
		if n == nil {
			n = f.insert(name, mode, b)
		} else if mode&TypeMask != Directory || n.Mode&TypeMask != Directory {
			return nil, fmt.Errorf("duplicate archive entry %q", name)
		}
		n.Mode = mode
		n.UID, n.GID = uint32(h.Uid), uint32(h.Gid)
		n.Atime = h.ModTime.UnixNano()
		n.Mtime, n.Ctime = n.Atime, n.Atime
		n.original = true
		if mode&TypeMask == Directory {
			dirtimes[n] = n.Mtime
		}
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return nil, err
	}
	for len(links) > 0 {
		pending := len(links)
		for name, target := range links {
			if _, err := f.resolve(target, false); err != nil {
				continue
			}
			if err := f.Link(target, name); err != nil {
				return nil, err
			}
			delete(links, name)
		}
		if pending == len(links) {
			return nil, fmt.Errorf("unresolved archive hard links: %v", links)
		}
	}
	for n, t := range dirtimes {
		n.Mtime, n.Ctime = t, t
	}
	f.dirty = false
	return f, nil
}
