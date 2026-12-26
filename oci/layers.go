package oci

import (
	"archive/tar"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Hard links share an entry. Its data stays in the spool even if a later
// layer removes the name that originally supplied the bytes.
type layerEntry struct {
	*tar.Header
	offset   int64
	children map[string]*layerEntry
	written  string
}

func layerDir() *layerEntry {
	return &layerEntry{
		Header:   &tar.Header{Typeflag: tar.TypeDir, Mode: 0755},
		children: make(map[string]*layerEntry),
	}
}

func mergeLayers(ctx context.Context, layers []v1.Layer, tempDir string, out io.Writer, report func(Progress)) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := os.CreateTemp(tempDir, ".layer-data-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, data.Close(), os.Remove(data.Name())) }()

	root := layerDir()
	buf := make([]byte, 64<<10)
	for i, layer := range layers {
		if err := ctx.Err(); err != nil {
			return err
		}
		var p *progressLayer
		if report != nil {
			p = &progressLayer{Layer: layer, report: report, event: Progress{Stage: Downloading, Layer: i + 1, Layers: len(layers)}}
			layer, err = p.track()
			if err != nil {
				return err
			}
		}
		if err := root.apply(ctx, layer, data, buf); err != nil {
			return fmt.Errorf("layer %d: %w", i+1, err)
		}
		if p != nil {
			p.event.Stage = LayerComplete
			report(p.event)
		}
	}
	if report != nil {
		report(Progress{Stage: Merging, Layers: len(layers)})
	}
	dst := bufio.NewWriterSize(out, len(buf))
	tw := tar.NewWriter(dst)
	if err := root.write(ctx, ".", tw, data, buf); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return errors.Join(dst.Flush(), ctx.Err())
}

type layerReader struct {
	ctx context.Context
	io.Reader
}

func (r layerReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func (root *layerEntry) apply(ctx context.Context, layer v1.Layer, data *os.File, buf []byte) (err error) {
	src, err := layer.Uncompressed()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, src.Close()) }()
	r := layerReader{ctx, src}
	tr := tar.NewReader(r)
	offset, err := data.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	// Keep os.File.ReadFrom from allocating a copy buffer for each entry.
	dst := struct{ io.Writer }{data}
	// Whiteouts apply only to lower layers, regardless of tar entry order.
	var entries []*layerEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		h.Name = path.Join("/", h.Name)
		base := path.Base(h.Name)
		if target, ok := strings.CutPrefix(base, ".wh."); ok {
			dir, err := root.directory(path.Dir(h.Name), false)
			if err != nil {
				return err
			}
			if dir != nil {
				if base == ".wh..wh..opq" {
					clear(dir.children)
				} else {
					delete(dir.children, target)
				}
			}
			continue
		}
		if h.Typeflag == tar.TypeGNUSparse {
			h.Typeflag = tar.TypeReg
		}
		entries = append(entries, &layerEntry{Header: h, offset: offset})
		if h.Size > 0 {
			n, err := io.CopyBuffer(dst, tr, buf)
			if err != nil {
				return err
			}
			offset += n
		}
	}
	// The layer's digest may only be checked at EOF, past the tar trailer.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}

	var links []string
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Name == "/" {
			if e.Typeflag != tar.TypeDir {
				return errors.New("image root is not a directory")
			}
			root.Header = e.Header
			continue
		}
		parent, err := root.directory(path.Dir(e.Name), true)
		if err != nil {
			return err
		}
		base := path.Base(e.Name)
		switch e.Typeflag {
		case tar.TypeDir:
			if old := parent.children[base]; old != nil && old.Typeflag == tar.TypeDir {
				e.children = old.children
			} else {
				e.children = make(map[string]*layerEntry)
			}
		case tar.TypeLink:
			links = append(links, e.Name)
		}
		parent.children[base] = e
	}
	for _, name := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := root.resolveHardlink(name); err != nil {
			return fmt.Errorf("hard link %s: %w", name, err)
		}
	}
	return nil
}

// Resolve each component in the guest tree, including relative symlink
// targets whose ".." must be evaluated after following earlier links.
func (root *layerEntry) directory(name string, create bool) (*layerEntry, error) {
	stack := []*layerEntry{root}
	links := 0
	for name != "" {
		part, rest, _ := strings.Cut(name, "/")
		name = rest
		switch part {
		case "", ".":
			continue
		case "..":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		parent := stack[len(stack)-1]
		child := parent.children[part]
		if child != nil && child.Typeflag == tar.TypeSymlink {
			if child.Linkname == "" {
				return nil, syscall.ENOENT
			}
			links++
			if links > 40 {
				return nil, syscall.ELOOP
			}
			if path.IsAbs(child.Linkname) {
				stack = stack[:1]
			}
			name = child.Linkname + "/" + rest
			continue
		}
		if child == nil || child.Typeflag != tar.TypeDir {
			if !create {
				return nil, nil
			}
			child = layerDir()
			parent.children[part] = child
		}
		stack = append(stack, child)
	}
	return stack[len(stack)-1], nil
}

func (root *layerEntry) resolveHardlink(name string) (*layerEntry, error) {
	dir, err := root.directory(path.Dir(name), false)
	if err != nil {
		return nil, err
	}
	base := path.Base(name)
	if dir == nil || dir.children[base] == nil {
		return nil, fmt.Errorf("missing target %s", name)
	}
	e := dir.children[base]
	switch e.Typeflag {
	case tar.TypeDir:
		return nil, fmt.Errorf("target %s is a directory", name)
	case tar.TypeLink:
		delete(dir.children, base) // A cycle now resolves to a missing target.
		e, err = root.resolveHardlink(path.Join("/", e.Linkname))
		if err != nil {
			return nil, err
		}
		dir.children[base] = e
	}
	return e, nil
}

func (e *layerEntry) write(ctx context.Context, name string, tw *tar.Writer, data *os.File, buf []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h := *e.Header
	h.Name = name
	h.Format = tar.FormatPAX
	if e.written != "" {
		h.Typeflag, h.Linkname, h.Size = tar.TypeLink, e.written, 0
	} else {
		e.written = name
	}
	if err := tw.WriteHeader(&h); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if h.Size > 0 {
		r := io.NewSectionReader(data, e.offset, h.Size)
		if _, err := io.CopyBuffer(tw, layerReader{ctx, r}, buf); err != nil {
			return err
		}
	}
	for _, key := range slices.Sorted(maps.Keys(e.children)) {
		if err := e.children[key].write(ctx, path.Join(name, key), tw, data, buf); err != nil {
			return err
		}
	}
	return nil
}
