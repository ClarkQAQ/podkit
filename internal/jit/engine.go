// Package jit compiles short AArch64 guest instruction sequences into native code.
// Each Engine belongs to a single guest thread.
package jit

import (
	"encoding/binary"
	"runtime"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
)

type Memory interface {
	arm64.Memory
	Fetch(addr uint64) (uint32, bool)
	Pointer(addr, size uint64, write bool) uintptr
}

const (
	maxInstructions = 64
	pageSize        = 4096
	arenaSize       = 32 << 20
	fastSize        = 16384
	validOffset     = uint32(unsafe.Offsetof(tlb{}.valid))
	pcOffset        = uint32(unsafe.Offsetof(arm64.CPU{}.PC))
	flagsOffset     = uint32(unsafe.Offsetof(arm64.CPU{}.NZCV))
	vectorOffset    = uint32(unsafe.Offsetof(arm64.CPU{}.V))
	tlsOffset       = uint32(unsafe.Offsetof(arm64.CPU{}.TLS))
)

type translation struct {
	tag, read, write, extra uint64
}

type tlb struct {
	pages      [256]translation
	miss, addr uint64
	blocks     uint64
	fast       *[fastSize]cachedBlock
	limit      uint64
	valid      [maxCodePages / 64]uint64
	archTLB
}

type cachedBlock struct {
	key   uint64
	entry uintptr
}

type Engine struct {
	*Cache
	*dispatch
	owned bool

	compiled, compileNanos uint64
	cold                   *codePage
	coldPC                 uint64
	retiredBlocks          uint64
}

func New() (*Engine, error) {
	e, err := new(Cache).Engine()
	if e != nil {
		e.owned = true
		e.threshold = 0
	}
	return e, err
}

// Invalidate drops guest data addresses immediately. Defer checking code
// until the new address space is available, including after exec.
func (e *Engine) Invalidate() {
	e.stale = true
	e.cold = nil
	e.InvalidateMemory()
}

// InvalidateMemory discards retired data mappings without recompiling guest code.
func (e *Engine) InvalidateMemory() {
	clear(e.table.pages[:])
	e.table.invalidateHints()
	clear(e.quick.pages[:])
}

// Stats reports executed blocks, newly compiled blocks and cumulative compile time.
func (e *Engine) Stats() (blocks, compiled, compileNanos uint64) {
	if e.dispatch == nil {
		return e.retiredBlocks, e.compiled, e.compileNanos
	}
	return e.table.blocks, e.compiled, e.compileNanos
}

func (e *Engine) Close() {
	if e.dispatch == nil {
		return
	}
	e.retiredBlocks = e.table.blocks
	if e.owned {
		e.Cache.Close()
	} else if len(e.idle) < 8 {
		e.table = tlb{valid: e.table.valid}
		e.quick = coldTLB{}
		e.stale = true
		e.idle = append(e.idle, e.dispatch)
	}
	e.dispatch = nil
	e.cold = nil
}

//go:noescape
func invoke(entry uintptr, c *arm64.CPU, t *tlb) int

// Run returns the number of guest instructions retired. Unsupported operations
// leave PC on the instruction so the interpreter can handle it.
func (e *Engine) Run(c *arm64.CPU, m Memory) int {
	return e.RunBudget(c, m, maxRun)
}

// RunBudget stops at a block boundary. The last block can straddle the
// scheduling quantum, but the native instruction counter must not overflow.
func (e *Engine) RunBudget(c *arm64.CPU, m Memory, budget int) int {
	n, _ := e.RunUntilFallback(c, m, budget)
	return n
}

// RunUntilFallback also reports whether the next instruction needs the
// interpreter. A fault after a native prefix need not re-enter the same block.
func (e *Engine) RunUntilFallback(c *arm64.CPU, m Memory, budget int) (int, bool) {
	e.cold = nil
	if e.dispatch == nil || len(e.arena) == 0 || budget <= 0 {
		return 0, budget > 0
	}
	if e.epoch != e.generation || e.stale {
		e.validate(m)
	}
	n := 0
	limit := min(maxRun-maxInstructions, budget-1)
	for n <= limit {
		pc := c.PC
		slot := &e.fast[(pc>>2^pc>>16)&(fastSize-1)]
		entry := slot.entry
		if slot.key != pc+1 {
			if pc&3 != 0 {
				break
			}
			entry = e.lookup(pc, m)
			if e.cold != nil {
				break
			}
			*slot = cachedBlock{pc + 1, entry}
		}
		if entry == 0 {
			break
		}
		e.table.limit = uint64(limit - n)
		ran := invoke(entry, c, &e.table)
		n += ran
		if e.table.miss != 0 {
			if !e.fill(m) {
				break
			}
		} else if ran == 0 {
			break
		}
	}
	runtime.KeepAlive(m)
	return n, n <= limit
}

func (e *Engine) fill(m Memory) bool {
	addr, size, write := e.table.addr, e.table.miss&255, e.table.miss&256 != 0
	page := addr / pageSize
	e.table.miss = 0
	if addr&(pageSize-1)+size > pageSize {
		return false
	}
	ptr := uint64(m.Pointer(page*pageSize, pageSize, write))
	if ptr == 0 {
		return false
	}
	e.table.update(page, ptr, write, m)
	return true
}

func (e *Engine) compile(pc uint64, m Memory, page *codePage) uintptr {
	b := compiler{code: e.code[:0], pc: pc, page: page, base: e.used}
	b.arena = uintptr(unsafe.Pointer(&e.arena[0]))
	b.begin(e)
	for b.n < maxInstructions && b.pc/pageSize == pc/pageSize {
		var op uint32
		if page.pageID != 0 {
			op = binary.LittleEndian.Uint32(b.page.data[b.pc&(pageSize-1):])
		} else {
			var ok bool
			op, ok = m.Fetch(b.pc)
			if !ok {
				break
			}
		}
		if b.branch(op) {
			if !b.extend {
				b.n++
				b.done = true
				break
			}
			b.extend = false
		} else if access, ok := decodeAccess(op, b.pc); ok {
			b.memory(access)
		} else if !b.emit(op) {
			break
		}
		b.pc += 4
		b.n++
	}
	if b.n == 0 {
		return 0
	}
	if !b.done {
		b.exit(b.pc, b.n)
	}
	e.code = b.code
	if len(b.code) > len(e.arena)-e.used {
		return 0
	}
	base := e.used
	if !e.patch(base, b.code) {
		return 0
	}
	e.used += len(b.code)
	b.link(e, pc)
	if e.failed {
		return 0
	}
	return b.arena + uintptr(base)
}

func (e *Engine) patch(offset int, code []byte) bool {
	if e.failed {
		return false
	}
	dst := e.arena[offset : offset+len(code)]
	if e.writer != nil {
		w := e.writer[offset : offset+len(code)]
		copy(w, code)
		rw, rx := uintptr(unsafe.Pointer(&w[0])), uintptr(unsafe.Pointer(&dst[0]))
		flushAlias(rw, rx, uintptr(len(w)))
		return true
	}
	// A failed transition back to executable may also affect earlier blocks.
	if !install(dst, code) {
		e.Cache.Close()
		e.failed = true
		return false
	}
	return true
}

type compiler struct {
	arena uintptr
	archCompiler
	page   *codePage
	base   int
	code   []byte
	pc     uint64
	n      int
	done   bool
	extend bool
}

// Inline only within one verified code page. Follow each target at most
// once and reuse existing translations except in short branch stubs.
func (b *compiler) trace(target uint64, direct bool) bool {
	if target == b.start || target == b.pc || target/pageSize != b.start/pageSize ||
		b.n >= maxInstructions-1 || b.page == nil {
		return false
	}
	off := target % pageSize / 4
	if b.page.offsets[off] != 0 && b.n > 2 || !b.inlineTarget(off, direct) {
		return false
	}
	seen := &b.visited[off/64]
	mask := uint64(1) << (off % 64)
	if *seen&mask != 0 {
		return false
	}
	*seen |= mask
	return true
}

func (b *compiler) word(v uint32) {
	b.code = binary.LittleEndian.AppendUint32(b.code, v)
}

func displacement(op uint32, bits int) uint64 {
	return uint64(int64(uint64(op)<<(64-bits)) >> (64 - bits))
}

func (b *compiler) adr(op uint32) uint64 {
	imm := displacement((op>>5&0x7ffff)<<2|op>>29&3, 21)
	if op>>31 != 0 {
		return b.pc&^4095 + (imm << 12)
	}
	return b.pc + imm
}

// ColdCode lends instructions from the last uncompiled entry until the
// next branch or change in code mapping.
func (e *Engine) ColdCode() []byte {
	if e == nil || e.cold == nil {
		return nil
	}
	code := e.cold.data[e.coldPC&(pageSize-1):]
	return code[:min(len(code), 4*maxInstructions)]
}

// ColdBranch keeps the interpreter on verified pages until the
// target is compiled or ready for promotion.
func (e *Engine) ColdBranch(pc uint64) []byte {
	if e.cold == nil || pc&3 != 0 {
		return nil
	}
	if pc/pageSize != e.coldPC/pageSize {
		base := pc &^ (pageSize - 1)
		ref := e.recentPage(base)
		page := ref.page
		if ref.base != base {
			page = e.dispatch.pages[base]
		}
		if page == nil || page.visits == nil {
			return nil
		}
		e.cold = page
		e.coldPC = pc
	}
	i := pc % pageSize / 4
	if e.cold.offsets[i] != 0 || e.cold.visits[i] >= e.threshold {
		return nil
	}
	e.cold.visits[i]++
	e.coldPC = pc
	return e.ColdCode()
}
