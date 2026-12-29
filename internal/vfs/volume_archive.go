package vfs

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

const volumeLimit = "podkit.volume.limit"

type archiveReader struct {
	ctx   context.Context
	src   io.Reader
	count int64
}

func (r *archiveReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.src.Read(b)
	r.count += int64(n)
	return n, err
}

func ExportVolume(ctx context.Context, dir string, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Join(dir, "data"))
	if err != nil {
		return err
	}
	defer root.Close()
	m := &mount{root: root, owners: filepath.Join(dir, "owners")}
	if err = m.loadLimit(dir); err != nil {
		return err
	}
	tw := tar.NewWriter(dst)
	links := make(map[uint64]string)
	buf := make([]byte, 64<<10)
	err = fs.WalkDir(root.FS(), ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		rel := filepath.FromSlash(name)
		i := m.infoAt(rel, fi)
		h := &tar.Header{Format: tar.FormatPAX, Name: name, Mode: int64(i.Mode & 07777), Uid: int(i.UID), Gid: int(i.GID), ModTime: time.Unix(0, i.Mtime)}
		switch {
		case fi.IsDir():
			h.Typeflag = tar.TypeDir
			if name == "." {
				h.PAXRecords = map[string]string{volumeLimit: strconv.FormatInt(m.usage.limit, 10)}
			}
		case fi.Mode()&fs.ModeSymlink != 0:
			h.Typeflag = tar.TypeSymlink
			h.Linkname, err = root.Readlink(rel)
			if err != nil {
				return err
			}
		case fi.Mode().IsRegular():
			h.Typeflag, h.Size = tar.TypeReg, i.Size
			if i.Nlink > 1 {
				if old, ok := links[i.Ino]; ok {
					h.Typeflag, h.Linkname, h.Size = tar.TypeLink, old, 0
				} else {
					links[i.Ino] = name
				}
			}
		default:
			return fmt.Errorf("unsupported volume entry %s: %s", name, fi.Mode())
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Size == 0 {
			return nil
		}
		file, err := root.Open(rel)
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = io.CopyBuffer(tw, &archiveReader{ctx: ctx, src: file}, buf)
		return err
	})
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Typeflag:   tar.TypeXGlobalHeader,
		PAXRecords: map[string]string{"podkit.volume.complete": "1"},
	}); err != nil {
		return err
	}
	return tw.Close()
}

func ImportVolume(ctx context.Context, dir string, src io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir = filepath.Clean(dir)
	if _, err := os.Lstat(dir); err == nil {
		return fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dir), ".import-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	data, owners := filepath.Join(stage, "data"), filepath.Join(stage, "owners")
	if err = os.Mkdir(data, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(owners, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(data)
	if err != nil {
		return err
	}
	m := &mount{root: root, owners: owners}
	err = m.importArchive(ctx, &archiveReader{ctx: ctx, src: src})
	if err = errors.Join(err, root.Close()); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(stage, dir)
}

func (m *mount) importArchive(ctx context.Context, src *archiveReader) error {
	tr := tar.NewReader(src)
	var dirs []*tar.Header
	complete := false
	buf := make([]byte, 64<<10)
	for {
		before := src.count
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar also accepts EOF at a header boundary. Require both
			// terminal blocks so an interrupted transfer cannot publish a prefix.
			if !complete || src.count-before < 1024 {
				return io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if complete {
			return errors.New("unexpected entry after volume end")
		}
		if h.Typeflag == tar.TypeXGlobalHeader && h.PAXRecords["podkit.volume.complete"] == "1" {
			complete = true
			continue
		}
		if !fs.ValidPath(h.Name) || h.Uid < 0 || h.Gid < 0 || h.Uid > math.MaxUint32 || h.Gid > math.MaxUint32 {
			return fmt.Errorf("invalid volume entry %q", h.Name)
		}
		name, err := filepath.Localize(h.Name)
		if err != nil {
			return err
		}
		if len(dirs) == 0 {
			if name != "." || h.Typeflag != tar.TypeDir {
				return errors.New("missing volume root")
			}
			size, err := strconv.ParseInt(h.PAXRecords[volumeLimit], 10, 64)
			if err != nil || size < 0 {
				return errors.New("invalid volume limit")
			}
			if err := writeMetadata(filepath.Join(filepath.Dir(m.owners), "size"), []byte(strconv.FormatInt(size, 10))); err != nil {
				return err
			}
		} else if name == "." {
			return fs.ErrExist
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if name != "." {
				err = m.root.Mkdir(name, 0700)
			}
			dirs = append(dirs, h)
		case tar.TypeReg:
			var file *os.File
			file, err = m.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				_, err = io.CopyBuffer(file, tr, buf)
				err = errors.Join(err, file.Sync(), file.Close())
			}
		case tar.TypeSymlink:
			err = m.root.Symlink(h.Linkname, name)
		case tar.TypeLink:
			var target string
			target, err = filepath.Localize(h.Linkname)
			if err == nil {
				err = m.root.Link(target, name)
			}
		default:
			return fmt.Errorf("unsupported volume entry %s", name)
		}
		if err != nil {
			return err
		}
		if err = m.setOwnerAt(name, uint32(h.Uid), uint32(h.Gid)); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			if err = m.restoreAttrs(h); err != nil {
				return err
			}
		}
	}
	if len(dirs) == 0 {
		return errors.New("missing volume root")
	}
	for _, h := range slices.Backward(dirs) {
		if err := m.restoreAttrs(h); err != nil {
			return err
		}
	}
	return nil
}

func (m *mount) restoreAttrs(h *tar.Header) error {
	name := filepath.FromSlash(h.Name)
	mode := fs.FileMode(h.Mode & 0777)
	if h.Mode&04000 != 0 {
		mode |= fs.ModeSetuid
	}
	if h.Mode&02000 != 0 {
		mode |= fs.ModeSetgid
	}
	if h.Mode&01000 != 0 {
		mode |= fs.ModeSticky
	}
	if err := m.root.Chmod(name, mode); err != nil {
		return err
	}
	return m.root.Chtimes(name, h.ModTime, h.ModTime)
}
