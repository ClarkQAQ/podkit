package vfs

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

const extentSize = 8 << 20

// A directory disk can reuse a file's extents until a write, resize,
// hole punch or shared mapping changes its contents.
type extentIndex struct {
	parts   map[[32]byte]bool
	byInode map[uint64][][32]byte
}

func newExtentIndex() extentIndex {
	return extentIndex{parts: make(map[[32]byte]bool), byInode: make(map[uint64][][32]byte)}
}

func (d *store) extent(sum [32]byte) string {
	return filepath.Join(d.dir, hex.EncodeToString(sum[:])+".extent")
}

// A directory-backed disk only rewrites changed extents. The metadata file
// is atomically replaced after all referenced data is on disk.
func (d *store) saveExtents(img *image) error {
	d.next = newExtentIndex()
	var buffer []byte
	for ino, r := range img.Nodes {
		if len(r.Extents) != 0 {
			d.next.byInode[ino] = r.Extents
			for _, sum := range r.Extents {
				d.next.parts[sum] = true
			}
			continue
		}
		if len(r.Pages) == 0 && r.backing == nil {
			continue
		}
		if r.backing != nil {
			r.Extents = slices.Clone(r.backing.sums)
		}
		offsets := slices.Sorted(maps.Keys(r.Pages))
		buffer = slices.Grow(buffer[:0], min(len(offsets), extentSize/pageSize)*(8+pageSize))
		for len(offsets) > 0 {
			base := offsets[0] / extentSize
			b := buffer[:0]
			for len(offsets) > 0 && offsets[0]/extentSize == base {
				off := offsets[0]
				b = binary.LittleEndian.AppendUint64(b, uint64(off))
				b = append(b, r.Pages[off]...)
				offsets = offsets[1:]
			}
			sum := sha256.Sum256(b)
			if !d.current.parts[sum] && !d.next.parts[sum] {
				f, err := os.CreateTemp(d.dir, ".extent-*")
				if err != nil {
					return err
				}
				_, err = f.Write(b)
				if err == nil {
					err = f.Sync()
				}
				if err = errors.Join(err, f.Close()); err == nil {
					err = os.Rename(f.Name(), d.extent(sum))
				}
				if err != nil {
					os.Remove(f.Name())
					return err
				}
			}
			if r.backing != nil {
				r.Extents[base] = sum
			} else {
				r.Extents = append(r.Extents, sum)
			}
		}
		for _, sum := range r.Extents {
			d.next.parts[sum] = true
		}
		r.Pages = nil
		d.next.byInode[ino] = r.Extents
		img.Nodes[ino] = r
	}
	return nil
}
func (d *store) loadExtents(ctx context.Context, img *image, lazy bool) error {
	reader := &extentReader{disk: d}
	d.current = newExtentIndex()
	for ino, r := range img.Nodes {
		if len(r.Extents) == 0 {
			continue
		}
		if d.dir == "" {
			return errors.New("missing filesystem extent directory")
		}
		if lazy && r.Mode&TypeMask == Regular {
			dense, err := d.denseExtents(ctx, r)
			if err != nil {
				return err
			}
			if dense {
				r.backing = &readExtents{reader: reader, sums: r.Extents, dense: true}
				for _, sum := range r.Extents {
					d.current.parts[sum] = true
				}
				d.current.byInode[ino] = r.Extents
				img.Nodes[ino] = r
				continue
			}
		}
		r.Pages = make(map[int64][]byte)
		for _, sum := range r.Extents {
			if err := ctx.Err(); err != nil {
				return err
			}
			b, err := os.ReadFile(d.extent(sum))
			if err != nil {
				return err
			}
			if sha256.Sum256(b) != sum || len(b)%(8+pageSize) != 0 {
				return errors.New("corrupt filesystem extent")
			}
			d.current.parts[sum] = true
			for len(b) > 0 {
				off := int64(binary.LittleEndian.Uint64(b))
				r.Pages[off] = b[8 : 8+pageSize : 8+pageSize]
				b = b[8+pageSize:]
			}
		}
		d.current.byInode[ino] = r.Extents
		img.Nodes[ino] = r
	}
	return nil
}

// A dense overlay has an exact 4 KiB charge and a direct offset-to-extent
// index. Sparse overlays need the full page index for quota and hole changes.
func (d *store) denseExtents(ctx context.Context, r fileRecord) (bool, error) {
	if r.Size <= 0 || (r.Size-1)/extentSize+1 != int64(len(r.Extents)) {
		return false, nil
	}
	for j, sum := range r.Extents {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		st, err := os.Stat(d.extent(sum))
		if err != nil {
			return false, err
		}
		size := min(extentSize, r.Size-int64(j)*extentSize)
		if !st.Mode().IsRegular() || st.Size() != rootPages(size)*(8+pageSize) {
			return false, nil
		}
	}
	return true, nil
}

func (i *inode) allocatedPages() int64 {
	if i.extents != nil && i.extents.dense {
		return rootPages(i.Size)
	}
	return int64(len(i.pages))
}

// Shape-changing operations and snapshots require every page. Plain reads
// use the shared read cache. A write takes ownership of just its extent.
func (i *inode) materialize() error {
	if i.extents == nil {
		return nil
	}
	if err := i.prepareRange(0, i.Size); err != nil {
		return err
	}
	i.extents = nil
	return nil
}

func (i *inode) prepareRange(start, end int64) error {
	e := i.extents
	if e == nil {
		return nil
	}
	if end > i.Size {
		return i.materialize()
	}
	if i.pages == nil {
		i.pages = make(map[int64][]byte)
	}
	for group := start / extentSize; group*extentSize < end; group++ {
		base := group * extentSize
		if i.pages[base] != nil {
			continue
		}
		index, err := e.reader.load(e.sums[group])
		if err != nil {
			return err
		}
		pages := e.reader.pages
		expected := rootPages(min(extentSize, i.Size-base))
		if index != group || int64(len(pages)) != expected {
			return errors.New("invalid dense filesystem extent")
		}
		for j := range expected {
			if pages[base+j*pageSize] == nil {
				return errors.New("missing dense filesystem page")
			}
		}
		maps.Copy(i.pages, pages)
		// Never share writable bytes between two files with identical digests.
		e.reader.pages = nil
	}
	return nil
}
