package jit

import (
	"time"
	"unsafe"
)

var appendOnly bool

// Compile a small working set eagerly. Under binary translation, new code
// beyond that budget must amortize two compilers, even on the first run.
const (
	eagerBytes   = 640 << 10
	maxCodePages = 4096
)

// Cache owns the executable arena for one VM. The kernel scheduler serializes
// all engines sharing it. Blocks contain no pointers into a guest or thread.
type Cache struct {
	archCache
	prepared, prepareNanos uint64
	pending                map[uint64][]int
	arena, writer          []byte
	used                   int
	code                   []byte
	generation             uint64
	pages                  map[uint64]*codePage
	pageCount              int
	eagerLimit             int
	threshold              uint8
	failed                 bool
	idle                   []*dispatch
}

// Prepared reports compilation during cache loading. It excludes the
// host translator warm-up and any instructions run by the guest.
func (c *Cache) Prepared() (uint64, uint64) {
	return c.prepared, c.prepareNanos
}

// Cold pages share a read-only zero table. Only Go code reads it, and
// compilation allocates a private table before publishing an entry.
type blockOffsets [pageSize / 4]uint32

var emptyOffsets blockOffsets

// Bound each translation to a single code page. Its complete identity is the
// guest virtual page number and the original bytes, including PC-relative data.
type codePage struct {
	pageID  uint16
	data    [pageSize]byte
	offsets *blockOffsets
	visits  *[pageSize / 4]uint8
	next    *codePage
	links   map[uint16][]int
}

type dispatch struct {
	quick             coldTLB
	table             tlb
	identity          uint64
	epoch             uint64
	stale, unverified bool
	fast              [fastSize]cachedBlock
	pages             map[uint64]*codePage
	recent            [256]pageRef
}

type pageRef struct {
	base uint64
	page *codePage
}

func (d *dispatch) recentPage(base uint64) *pageRef {
	return &d.recent[(base>>12^base>>20)&255]
}

type pageSource interface {
	CodePage(uint64) *[pageSize]byte
}

func (c *Cache) Engine() (*Engine, error) {
	if c.arena == nil && !c.failed {
		c.threshold = 4
		c.eagerLimit = eagerBytes
		if appendOnly {
			c.threshold = 144
			c.eagerLimit = 64 << 10
		}
		if err := c.allocate(arenaSize); err != nil {
			return nil, err
		}
		c.pages = make(map[uint64]*codePage)
	}
	var d *dispatch
	if n := len(c.idle); n > 0 {
		d = c.idle[n-1]
		c.idle = c.idle[:n-1]
	} else {
		d = &dispatch{epoch: c.generation, pages: make(map[uint64]*codePage)}
	}
	e := &Engine{Cache: c, dispatch: d}
	e.table.fast = &d.fast
	c.attach(&e.table)
	return e, nil
}

func (c *Cache) Close() {
	c.saveProfile()
	if c.arena != nil {
		c.release()
	}
	*c = Cache{generation: c.generation + 1}
}

func (c *Cache) reset() {
	c.archCache = archCache{}
	if appendOnly && c.writer != nil {
		c.release()
		c.arena, c.writer = nil, nil
		if c.allocate(arenaSize) != nil {
			c.failed = true
		}
	}
	clear(c.pages)
	c.pageCount = 0
	clear(c.pending)
	c.used = 0
	c.generation++
	for _, d := range c.idle {
		d.clear(c.generation)
	}
}

func (e *Engine) lookup(pc uint64, m Memory) uintptr {
	if e.used+65536 > len(e.arena) || e.pageCount >= maxCodePages {
		e.Cache.reset()
		if e.failed {
			return 0
		}
		e.dispatch.clear(e.generation)
	}
	base := pc &^ (pageSize - 1)
	ref := e.recentPage(base)
	page := ref.page
	if ref.base != base || page == nil {
		page = e.dispatch.pages[base]
		if page == nil {
			page = e.resolvePage(pc, m)
			if page == nil {
				return 0
			}
		}
		*ref = pageRef{base, page}
	}
	return e.entry(pc, m, page)
}

func (e *Engine) resolvePage(pc uint64, m Memory) *codePage {
	base := pc &^ (pageSize - 1)
	var page *codePage
	if source, ok := m.(pageSource); ok {
		data := source.CodePage(pc)
		if data == nil {
			e.unverified = true
			return nil
		}
		for page = e.Cache.pages[base]; page != nil; page = page.next {
			if page.data == *data {
				break
			}
		}
		if page == nil {
			page = &codePage{data: *data, offsets: &emptyOffsets, next: e.Cache.pages[base]}
			e.Cache.pages[base] = page
			e.pageCount++
			page.pageID = uint16(e.pageCount)
		}
	} else {
		page = &codePage{offsets: &emptyOffsets}
		e.unverified = true
	}
	e.dispatch.pages[base] = page
	if page.pageID != 0 {
		e.table.valid[(page.pageID-1)>>6] |= uint64(1) << ((page.pageID - 1) & 63)
	}
	return page
}

func (e *Engine) entry(pc uint64, m Memory, page *codePage) uintptr {
	i := pc % pageSize / 4
	switch off := page.offsets[i]; off {
	case 0:
		if page.pageID != 0 && e.threshold > 0 && e.used >= e.eagerLimit {
			if page.visits == nil {
				page.visits = new([pageSize / 4]uint8)
			}
			if page.visits[i] < e.threshold {
				page.visits[i]++
				e.cold, e.coldPC = page, pc
				return 0
			}
		}
		if page.offsets == &emptyOffsets {
			page.offsets = new(blockOffsets)
		}
		start := time.Now()
		entry := e.compile(pc, m, page)
		if entry != 0 {
			e.compiled++
			e.compileNanos += uint64(time.Since(start))
			page.offsets[i] = uint32(entry-uintptr(unsafe.Pointer(&e.arena[0]))) + 1
		} else {
			page.offsets[i] = ^uint32(0)
		}
		return entry
	case ^uint32(0):
		return 0
	default:
		return uintptr(unsafe.Pointer(&e.arena[off-1]))
	}
}

func (d *dispatch) clear(epoch uint64) {
	d.identity = 0
	clear(d.table.valid[:])
	d.table.invalidateHints()
	clear(d.recent[:])
	clear(d.pages)
	clear(d.fast[:])
	d.epoch, d.stale, d.unverified = epoch, false, false
}

// Every cached jump target must still belong to an unchanged executable
// page. Failed fetches have no page identity, so discard those tables.
func (e *Engine) validate(m Memory) {
	src, ok := m.(pageSource)
	if !ok || e.unverified || e.epoch != e.generation {
		e.dispatch.clear(e.generation)
		return
	}
	// Fork and exec may reuse an immutable code layout. Unknown or
	// changed identities still require byte-by-byte page validation.
	var id uint64
	if layout, ok := m.(interface{ CodeIdentity() uint64 }); ok {
		id = layout.CodeIdentity()
		if id != 0 && id == e.dispatch.identity {
			e.stale = false
			return
		}
	}
	for base, page := range e.dispatch.pages {
		if data := src.CodePage(base); data == nil || *data != page.data {
			e.dispatch.clear(e.generation)
			break
		}
	}
	e.dispatch.identity = id
	e.stale = false
}
