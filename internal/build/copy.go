package build

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

// Only exported fields enter the COPY cache key. Large files are streamed
// again on a miss and checked against the digest used for the lookup.
type copyEntry struct {
	Name, Link     string
	Mode, UID, GID uint32
	Hardlink       string
	Hash           [sha256.Size]byte
	data           []byte
	source         *vfs.FS
	file           string
	size           int64
	mtime          int64
}

type copyInput struct {
	Name    string
	Entries []copyEntry
	unpack  bool
}

func (b *builder) copy(s *stage, src *vfs.FS, step string, c instructions.SourcesAndDest, chown, chmod string, unpack bool) error {
	if len(c.SourceContents) != 0 || len(c.SourcePaths) == 0 || c.DestPath == "" {
		return errors.New("expected source paths and a destination")
	}
	var mode uint64
	var err error
	if chmod != "" {
		mode, err = strconv.ParseUint(chmod, 8, 12)
		if err != nil {
			return fmt.Errorf("invalid octal --chmod %q", chmod)
		}
	}
	root := "/"
	if src == b.source {
		root = "/context"
	}
	var inputs []copyInput
	for _, spec := range c.SourcePaths {
		if spec == "" || strings.Contains(spec, "://") {
			return fmt.Errorf("expected a local source path, got %q", spec)
		}
		names, err := glob(src, root, path.Join("/", spec))
		if err != nil {
			return err
		}
		before := len(inputs)
		for _, name := range names {
			input := copyInput{Name: name, unpack: unpack}
			err := b.collect(src, path.Join(root, name), name, "", &input, map[uint64]string{})
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if len(input.Entries) == 0 {
				continue
			}
			if unpack && input.Entries[0].Mode&vfs.TypeMask == vfs.Regular && isArchive(input.Entries[0].data) {
				fs, err := vfs.Load(bytes.NewReader(input.Entries[0].data))
				if err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
				input.Entries = nil
				if err := b.collect(fs, "/", "/", "", &input, map[uint64]string{}); err != nil {
					return err
				}
			}
			inputs = append(inputs, input)
		}
		if before == len(inputs) {
			return fmt.Errorf("no source files matching %q", spec)
		}
	}
	dst := s.absolute(c.DestPath)
	return b.cached(s, step, digest(inputs, c.DestPath, chown, chmod), func(fs *vfs.FS) error {
		var uid, gid uint32
		if chown != "" {
			uid, gid, err = ownership(fs, chown)
			if err != nil {
				return err
			}
		}
		existing, _ := fs.Lookup(dst, true)
		isDir := strings.HasSuffix(c.DestPath, "/") || existing != nil && existing.IsDir()
		if len(inputs) > 1 && !isDir {
			return errors.New("multiple sources require a directory destination")
		}
		for _, input := range inputs {
			base := dst
			if isDir && input.Entries[0].Mode&vfs.TypeMask != vfs.Directory {
				base = path.Join(base, path.Base(input.Name))
			}
			for _, e := range input.Entries {
				if err := b.ctx.Err(); err != nil {
					return err
				}
				if chown != "" {
					e.UID, e.GID = uid, gid
				}
				if chmod != "" {
					e.Mode = e.Mode&vfs.TypeMask | uint32(mode)
				}
				if err := b.writeEntry(fs, base, e); err != nil {
					return fmt.Errorf("%s: %w", path.Join(base, e.Name), err)
				}
			}
		}
		return nil
	})
}

func glob(fs *vfs.FS, root, spec string) ([]string, error) {
	names := []string{"/"}
	for _, part := range strings.Split(strings.TrimPrefix(spec, "/"), "/") {
		if !strings.ContainsAny(part, "*?[\\") {
			for i := range names {
				names[i] = path.Join(names[i], part)
			}
			continue
		}
		var next []string
		for _, dir := range names {
			n, err := fs.Lookup(path.Join(root, dir), true)
			if err != nil || !n.IsDir() {
				continue
			}
			children, err := n.ReadDir()
			if err != nil {
				return nil, err
			}
			for _, child := range children {
				match, err := path.Match(part, child.Name)
				if err != nil {
					return nil, err
				}
				if match {
					next = append(next, path.Join(dir, child.Name))
				}
			}
		}
		names = next
	}
	return names, nil
}

// Preserve directory structure when an ignore rule excludes a directory
// but a later negation includes files below it.
func (b *builder) collect(fs *vfs.FS, file, name, rel string, input *copyInput, links map[uint64]string) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	// A local --home under the project must not make COPY . depend on
	// its own checkpoints, image store or active lease.
	if fs == b.source && rel != "" && (name == b.managed || b.managed == "/" && (name == "/build" || name == "/oci")) {
		return nil
	}
	n, err := fs.Lookup(file, false)
	if err != nil {
		return err
	}
	st := n.Stat()
	var ignored bool
	if fs == b.source {
		st.UID, st.GID = 0, 0
		if b.ignore != nil && name != "/" {
			ignored, err = b.ignore.MatchesOrParentMatches(filepath.FromSlash(strings.TrimPrefix(name, "/")))
			if err != nil {
				return err
			}
			if ignored && (!n.IsDir() || !b.ignore.Exclusions()) {
				return nil
			}
		}
	}
	e := copyEntry{Name: rel, Mode: st.Mode, UID: st.UID, GID: st.GID, mtime: st.Mtime}
	switch st.Mode & vfs.TypeMask {
	case vfs.Directory:
		start := len(input.Entries)
		input.Entries = append(input.Entries, e)
		children, err := n.ReadDir()
		if err != nil {
			return err
		}
		for _, child := range children {
			if err := b.collect(fs, path.Join(file, child.Name), path.Join(name, child.Name), path.Join(rel, child.Name), input, links); err != nil {
				return err
			}
		}
		if ignored && len(input.Entries) == start+1 {
			input.Entries = input.Entries[:start]
		}
		return nil
	case vfs.Regular:
		if st.Nlink > 1 && st.Ino != 0 {
			e.Hardlink = links[st.Ino]
			if e.Hardlink == "" {
				links[st.Ino] = rel
			}
		}
		if e.Hardlink != "" {
			break
		}
		if st.Size <= copyBufferSize || input.unpack && rel == "" {
			e.data, err = fs.ReadFile(file)
			e.Hash = sha256.Sum256(e.data)
		} else {
			e.source, e.file, e.size = fs, file, st.Size
			e.Hash, err = b.streamFile(e, nil)
		}
	case vfs.Symlink:
		e.Link, err = fs.Readlink(file)
	case vfs.FIFO:
	default:
		return fmt.Errorf("unsupported source type %s", name)
	}
	if err != nil {
		return err
	}
	input.Entries = append(input.Entries, e)
	return nil
}

const copyBufferSize = 64 << 10

func (b *builder) streamFile(e copyEntry, dst *vfs.Node) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	src, err := e.source.Open(e.file, 0, 0)
	if err != nil {
		return sum, err
	}
	defer src.Close()
	if b.copyBuf == nil {
		b.copyBuf = make([]byte, copyBufferSize)
	}
	h := sha256.New()
	if src.Stat().Size != e.size {
		return sum, fmt.Errorf("source %s changed during copy", e.file)
	}
	for off := int64(0); off < e.size; {
		if err := b.ctx.Err(); err != nil {
			return sum, err
		}
		buf := b.copyBuf[:min(e.size-off, copyBufferSize)]
		if _, err := src.ReadAt(buf, off); err != nil {
			return sum, err
		}
		h.Write(buf)
		if dst != nil {
			if _, err := dst.WriteAt(buf, off); err != nil {
				return sum, err
			}
		}
		off += int64(len(buf))
	}
	h.Sum(sum[:0])
	if src.Stat().Size != e.size || dst != nil && sum != e.Hash {
		return sum, fmt.Errorf("source %s changed during copy", e.file)
	}
	return sum, nil
}

func (b *builder) writeEntry(fs *vfs.FS, base string, e copyEntry) error {
	dst := path.Join(base, e.Name)
	kind := e.Mode & vfs.TypeMask
	if kind == vfs.Directory {
		if n, err := fs.Lookup(dst, true); err == nil && n.IsDir() && e.Name == "" {
			return nil
		}
		if err := fs.MkdirAll(dst, 0755); err != nil {
			return err
		}
	} else {
		if err := fs.MkdirAll(path.Dir(dst), 0755); err != nil {
			return err
		}
		if err := fs.Remove(dst, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if e.Hardlink != "" {
			return fs.Link(path.Join(base, e.Hardlink), dst)
		}
		var err error
		switch kind {
		case vfs.Symlink:
			err = fs.Symlink(e.Link, dst)
		case vfs.FIFO:
			err = fs.CreateNode(dst, e.Mode)
		default:
			err = fs.WriteFile(dst, e.data, e.Mode)
		}
		if err != nil {
			return err
		}
	}
	n, err := fs.Lookup(dst, false)
	if err != nil {
		return err
	}
	if e.source != nil {
		if _, err := b.streamFile(e, n); err != nil {
			return err
		}
	}
	if err := n.Chown(int(e.UID), int(e.GID)); err != nil {
		return err
	}
	if kind != vfs.Symlink {
		if err := n.Chmod(e.Mode); err != nil {
			return err
		}
	}
	return n.Chtimes(e.mtime, e.mtime)
}

func ownership(fs *vfs.FS, spec string) (uint32, uint32, error) {
	lookup := func(file, name string) (uint32, error) {
		if id, err := strconv.ParseUint(name, 10, 32); err == nil {
			return uint32(id), nil
		}
		data, err := fs.ReadFile(file)
		if err != nil {
			return 0, fmt.Errorf("--chown %q: %s: %w", spec, file, err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) > 2 && fields[0] == name {
				id, err := strconv.ParseUint(fields[2], 10, 32)
				return uint32(id), err
			}
		}
		return 0, fmt.Errorf("--chown: missing %q in %s", name, file)
	}
	user, group, _ := strings.Cut(spec, ":")
	uid, err := lookup("/etc/passwd", user)
	if err != nil || group == "" {
		return uid, uid, err
	}
	gid, err := lookup("/etc/group", group)
	return uid, gid, err
}

func isArchive(data []byte) bool {
	var r io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(r)
		if err != nil {
			return false
		}
		defer z.Close()
		r = z
	}
	_, err := tar.NewReader(r).Next()
	return err == nil
}
