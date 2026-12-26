package jit

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

// Persist only guest input to the compiler. All generated addresses are
// resolved afresh in the receiving VM. Restored pages stay out of dispatch
// until resolvePage verifies the full page against the running image.
const (
	profileVersion = "UKP1"
	profileLimit   = 4096
	recordSize     = 17 // PC, last indirect target, compilation tier
	profileSize    = 16 + maxCodePages*(8+pageSize+pageSize/4) + profileLimit*recordSize
)

type archCache struct {
	profile *profile
}

type profile struct {
	file    string
	blocks  []profileBlock
	targets [profileLimit]uint64
	visits  map[*codePage]*[pageSize / 4]uint8
	plan    map[uint64]*profileBlock
	dirty   bool
}

type profileBlock struct {
	index int
	pc    uint64
	page  *codePage
	tier  byte
	links []int
}

func (c *archCache) attach(t *tlb) {
	if c.profile != nil {
		t.targets = &c.profile.targets
	}
}

// PrepareCache overlaps a warm rebuild with rootfs loading. An empty cache
// needs no worker and can defer allocating the profile until the VM opens.
func PrepareCache(dir string) func() Cache {
	name := filepath.Join(dir, "amd64.profile")
	var ready chan Cache
	f, err := os.Open(name)
	if err == nil {
		ready = make(chan Cache, 1)
		go func() {
			raw, err := io.ReadAll(io.LimitReader(f, profileSize+1))
			f.Close()
			var c Cache
			if err != nil || !c.restoreProfile(raw) {
				c.Close()
			}
			ready <- c
		}()
	}
	return func() Cache {
		var c Cache
		if ready != nil {
			c = <-ready
		}
		if c.profile == nil {
			c.profile = new(profile)
		}
		c.profile.file = name
		return c
	}
}

func (c *Cache) restoreProfile(raw []byte) bool {
	if len(raw) < 16 || len(raw) > profileSize || string(raw[:4]) != profileVersion {
		return false
	}
	le := binary.LittleEndian
	if le.Uint32(raw[4:]) != crc32.ChecksumIEEE(raw[8:]) {
		return false
	}
	n, blocks := le.Uint32(raw[8:]), le.Uint32(raw[12:])
	raw = raw[16:]
	if n == 0 || n > maxCodePages || blocks == 0 || blocks > profileLimit || len(raw) != int(n)*(8+pageSize+pageSize/4)+int(blocks)*recordSize {
		return false
	}

	e, err := c.Engine()
	if err != nil {
		return false
	}
	defer e.Close()
	p := &profile{blocks: make([]profileBlock, blocks), visits: make(map[*codePage]*[pageSize / 4]uint8), plan: make(map[uint64]*profileBlock, blocks)}
	c.profile = p
	for range n {
		base := le.Uint64(raw)
		if base >= memory.Limit || base%pageSize != 0 || c.pages[base] != nil {
			return false
		}
		c.pageCount++
		page := &codePage{pageID: uint16(c.pageCount), offsets: new(blockOffsets)}
		copy(page.data[:], raw[8:])
		v := new([pageSize / 4]uint8)
		copy(v[:], raw[8+pageSize:])
		page.visits = v
		p.visits[page] = v
		c.pages[base] = page
		raw = raw[8+pageSize+pageSize/4:]
	}
	for i := range p.blocks {
		r := &p.blocks[i]
		r.index = i
		r.pc = le.Uint64(raw)
		p.targets[i] = le.Uint64(raw[8:])
		r.tier = raw[16]
		raw = raw[recordSize:]
		r.page = c.pages[r.pc&^(pageSize-1)]
		if r.pc&3 != 0 || r.page == nil || p.plan[r.pc] != nil || r.tier > 2 {
			return false
		}
		p.plan[r.pc] = r
		// The plan already knows its forward entries. Keep short blocks
		// compact on a translating host, but allow hot traces to inline.
		if appendOnly && r.tier != 2 {
			r.page.offsets[r.pc%pageSize/4] = ^uint32(0)
		}
	}
	start := time.Now()
	for _, r := range p.blocks {
		if c.used+65536 > len(c.arena) {
			return false
		}
		if r.tier == 0 {
			r.page.visits = nil
		} else {
			r.page.visits = p.visits[r.page]
		}
		entry := e.compile(r.pc, nil, r.page)
		if entry == 0 {
			return false
		}
		r.page.offsets[r.pc%pageSize/4] = uint32(entry-uintptr(unsafe.Pointer(&c.arena[0]))) + 1
	}
	for _, page := range c.pages {
		page.visits = nil
		if appendOnly {
			// Retain branch feedback for the next rebuild. A separate,
			// capped copy lets frequently interpreted paths start warmer
			// while requiring fresh observations before compilation.
			page.visits = new([pageSize / 4]uint8)
			for i, v := range p.visits[page] {
				page.visits[i] = min(v, c.threshold-c.threshold/3)
			}
		}
	}
	// Finish every forward reference before publishing any block to
	// Rosetta. It may retain translated instructions across alias writes.
	for _, r := range p.blocks {
		offset := r.page.offsets[r.pc%pageSize/4] - 1
		for _, at := range r.links {
			var rel [4]byte
			le.PutUint32(rel[:], offset-uint32(at+4))
			if !e.patch(at, rel[:]) {
				return false
			}
		}
	}
	c.prepared, c.prepareNanos = uint64(blocks), uint64(time.Since(start))
	if appendOnly {
		// Resolve the host translator's first-use cost in parallel with
		// rootfs loading. No mapped guest memory or guest state is present.
		// The zero budget stops at the first block exit.
		var cpu arm64.CPU
		for _, r := range p.blocks {
			cpu = arm64.CPU{PC: r.pc}
			e.table.miss = 0
			offset := r.page.offsets[r.pc%pageSize/4] - 1
			invoke(uintptr(unsafe.Pointer(&c.arena[offset])), &cpu, &e.table)
		}
	}
	p.plan = nil
	for i := range p.blocks {
		p.blocks[i].links = nil
	}
	return true
}

func (c *Cache) saveProfile() {
	p := c.profile
	if p == nil || !p.dirty || p.file == "" || len(p.blocks) == 0 {
		return
	}
	le := binary.LittleEndian
	raw := make([]byte, 16, 16+len(c.pages)*(8+pageSize+pageSize/4)+len(p.blocks)*recordSize)
	copy(raw, profileVersion)
	// Keep a single image per virtual page. A different image is always
	// eligible for normal runtime compilation.
	pages := make(map[uint64]*codePage)
	for _, r := range p.blocks {
		pages[r.pc&^(pageSize-1)] = r.page
	}
	le.PutUint32(raw[8:], uint32(len(pages)))
	var empty [pageSize / 4]uint8
	for base, page := range pages {
		raw = le.AppendUint64(raw, base)
		raw = append(raw, page.data[:]...)
		v := p.visits[page]
		if v == nil {
			v = page.visits
		}
		if v == nil {
			v = &empty
		}
		raw = append(raw, v[:]...)
	}
	var n uint32
	for i, r := range p.blocks {
		if pages[r.pc&^(pageSize-1)] != r.page {
			continue
		}
		raw = le.AppendUint64(raw, r.pc)
		raw = le.AppendUint64(raw, p.targets[i])
		raw = append(raw, r.tier)
		n++
	}
	le.PutUint32(raw[12:], n)
	le.PutUint32(raw[4:], crc32.ChecksumIEEE(raw[8:]))
	dir := filepath.Dir(p.file)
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
		_ = os.Rename(f.Name(), p.file)
	}
}
