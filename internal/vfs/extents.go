package vfs

import (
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

func (d *store) extent(sum [32]byte) string {
	return filepath.Join(d.dir, hex.EncodeToString(sum[:])+".extent")
}

// A directory-backed disk only rewrites changed extents. The metadata file
// is atomically replaced after all referenced data is on disk.
func (d *store) saveExtents(img *image) error {
	d.next = map[[32]byte]bool{}
	for ino, r := range img.Nodes {
		if len(r.Pages) == 0 {
			continue
		}
		offsets := slices.Sorted(maps.Keys(r.Pages))
		for len(offsets) > 0 {
			base := offsets[0] / extentSize
			var b []byte
			for len(offsets) > 0 && offsets[0]/extentSize == base {
				off := offsets[0]
				b = binary.LittleEndian.AppendUint64(b, uint64(off))
				b = append(b, r.Pages[off]...)
				offsets = offsets[1:]
			}
			sum := sha256.Sum256(b)
			if !d.parts[sum] && !d.next[sum] {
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
			d.next[sum] = true
			r.Extents = append(r.Extents, sum)
		}
		r.Pages = nil
		img.Nodes[ino] = r
	}
	return nil
}
func (d *store) loadExtents(img *image) error {
	d.parts = map[[32]byte]bool{}
	for ino, r := range img.Nodes {
		if len(r.Extents) == 0 {
			continue
		}
		if d.dir == "" {
			return errors.New("missing filesystem extent directory")
		}
		r.Pages = make(map[int64][]byte)
		for _, sum := range r.Extents {
			b, err := os.ReadFile(d.extent(sum))
			if err != nil {
				return err
			}
			if sha256.Sum256(b) != sum || len(b)%(8+pageSize) != 0 {
				return errors.New("corrupt filesystem extent")
			}
			d.parts[sum] = true
			for len(b) > 0 {
				off := int64(binary.LittleEndian.Uint64(b))
				r.Pages[off] = b[8 : 8+pageSize : 8+pageSize]
				b = b[8+pageSize:]
			}
		}
		img.Nodes[ino] = r
	}
	return nil
}
