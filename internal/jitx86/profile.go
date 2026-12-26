package jitx86

import (
	"cmp"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// Only guest addresses, executable page contents and entry counters cross
// VM boundaries. A new engine resolves every host pointer independently.
const (
	profileMagic  = "PKX1"
	profileRecord = 8 + 2*memory.PageSize
	profilePages  = 512
	profileLimit  = 8 + profilePages*profileRecord
	profileBlocks = 6144
)

func profilePath(dir string) string {
	return filepath.Join(dir, "x86-64-"+runtime.GOARCH+".profile")
}

// PrepareProfile starts rebuilding in parallel with rootfs loading. Only
// a single-vCPU engine owns these translations.
func PrepareProfile(dir string) func() *Engine {
	f, err := os.Open(profilePath(dir))
	if err != nil {
		return func() *Engine { return nil }
	}
	ready := make(chan *Engine)
	stop := make(chan struct{})
	go func() {
		ready <- rebuildProfile(readProfile(f), stop)
	}()
	return func() *Engine {
		close(stop)
		return <-ready
	}
}

func readProfile(f *os.File) []byte {
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() <= 8 || info.Size() > profileLimit {
		return nil
	}
	raw := make([]byte, info.Size())
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil
	}
	return raw
}

func rebuildProfile(raw []byte, stop <-chan struct{}) *Engine {
	le := binary.LittleEndian
	if len(raw) <= 8 || len(raw) > profileLimit || (len(raw)-8)%profileRecord != 0 ||
		string(raw[:4]) != profileMagic || le.Uint32(raw[4:]) != crc32.ChecksumIEEE(raw[8:]) {
		return nil
	}
	raw = raw[8:]
	records := raw
	e := &Engine{pages: make(map[uint64]*codePage, len(raw)/profileRecord)}
	for len(raw) > 0 {
		base := le.Uint64(raw)
		if base >= memory.Limit || base&memory.Mask != 0 || e.pages[base] != nil {
			return nil
		}
		p := &codePage{visits: new([memory.PageSize]uint8)}
		copy(p.data[:], raw[8:])
		e.pages[base] = p
		e.pageCount++
		// Preserve hot entries for on-demand compilation. Keep other
		// observations as branch hints without accumulating heat across VMs.
		for i, n := range raw[8+memory.PageSize : profileRecord] {
			if n > compileThreshold {
				return nil
			}
			if n == compileThreshold {
				p.visits[i] = n
			} else if n != 0 {
				p.visits[i] = 1
			}
		}
		raw = raw[profileRecord:]
	}
	// Deliberately leave both dispatch caches empty. lookup must verify
	// the live executable page byte for byte and match the entry offset.
	remaining := profileBlocks

	for len(records) > 0 {
		// Once the rootfs is ready, defer any remaining pages to lookup.
		if e.Compiled != 0 {
			select {
			case <-stop:
				return e
			default:
			}
		}
		base := le.Uint64(records)
		visits := (*[memory.PageSize]uint8)(records[8+memory.PageSize:])
		records = records[profileRecord:]
		p := e.pages[base]

		for i, n := range p.visits {
			if n < compileThreshold {
				continue
			}
			var b block
			e.compile(p, base+uint64(i), &b, &e.arena, visits)
			if e.arena.Full() || e.pages == nil {
				e.Close()
				return nil
			}
			if p.offsets == nil {
				p.offsets = make(map[uint16]block)
			}
			p.offsets[uint16(i)] = b
			if b.entry != 0 {
				e.resolve(p, uint16(i), b)
			}
			remaining--
			if remaining == 0 {
				return e
			}
		}
	}
	return e
}

func (e *Engine) SaveProfile(dir string) {
	if dir == "" || e.Blocks == 0 || len(e.pages) == 0 || e.shared != nil {
		return
	}
	le := binary.LittleEndian
	raw := make([]byte, 8, min(profileLimit, 8+e.pageCount*profileRecord))
	copy(raw, profileMagic)

	// Rebuild pages with many cold entries first. Short-lived processes
	// spend more time reaching the threshold than long-running loops.
	type record struct {
		base uint64
		page *codePage
		cold int
	}
	items := make([]record, 0, len(e.pages))
	for base, p := range e.pages {
		if len(p.offsets) == 0 {
			continue
		}
		cold := 0
		for _, n := range p.visits {
			if n > 0 && n < compileThreshold {
				cold++
			}
		}
		items = append(items, record{base, p, cold})
	}
	slices.SortFunc(items, func(a, b record) int {
		return cmp.Or(cmp.Compare(b.cold, a.cold), cmp.Compare(a.base, b.base))
	})
	for _, item := range items {
		base, p := item.base, item.page
		if len(raw) >= profileLimit {
			break
		}
		raw = le.AppendUint64(raw, base)
		raw = append(raw, p.data[:]...)
		raw = append(raw, p.visits[:]...)
	}
	if len(raw) == 8 {
		return
	}
	le.PutUint32(raw[4:], crc32.ChecksumIEEE(raw[8:]))
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".jit-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if f.Close() == nil && err == nil {
		_ = os.Rename(f.Name(), profilePath(dir))
	}
}
