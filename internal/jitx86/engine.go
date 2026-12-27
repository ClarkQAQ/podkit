// Package jitx86 translates Linux x86-64 user instructions to native code.
package jitx86

import (
	"runtime"
	"time"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

type Memory interface {
	x86.Memory
	FetchPage(uint64) *[4096]byte
	CodeIdentity() uint64
	Pointer(uint64, uint64, bool) uintptr
}

type insn struct {
	pc   uint64
	inst x.Inst
}

// Independent tags validate both the page identity and the access type.
// Zero always denotes an empty slot.
type translation struct{ readTag, read, writeTag, write uint64 }
type tlb struct {
	pages                    [256]translation
	addr, size, write        uint64
	fast                     *[32768]fastEntry
	identity, budget, blocks uint64
	parallel                 uint64
	hints                    [2][hintSlots]struct{ tag, bias uint64 }
}

type block struct {
	entry uintptr
	count uint8
}

type splitKey struct {
	offset uint16
	raw    [15]byte
}

type pendingLink struct {
	at    uintptr
	dest  uint16
	count uint8
}

type codePage struct {
	pending []pendingLink
	data    [4096]byte
	offsets map[uint16]block
	split   map[splitKey]block
	visits  *[4096]uint8
	next    *codePage
}

type fastEntry struct {
	pc, identity uint64
	entry        uintptr
	count        uint64
}

const pageLimit = 1024

// Wait for two native windows of sustained execution before emitting
// larger memory probes. Cold code pays only for the indexed TLB.
const (
	nativeWindow  = 16384
	hintThreshold = 2 * nativeWindow
)

type spaceTable struct {
	space   *memory.Space
	version uint64
	run     int
	tlb
}

type Engine struct {
	shared    *Cache
	tables    [4]*spaceTable
	current   *spaceTable
	hinted    bool
	victim    int
	arena     jit.Arena
	pages     map[uint64]*codePage
	pageCount int
	fast      [32768]fastEntry
	recent    [256]struct {
		base, identity uint64
		page           *codePage
	}
	table                          tlb
	compiler                       emitter
	block                          [48]insn
	Blocks, Compiled, CompileNanos uint64
}

//go:noescape
func enter(entry uintptr, cpu *x86.CPU, table *tlb) int

func (e *Engine) Close() {
	e.arena.Close()
	e.pages = nil
	e.pageCount = 0
	e.table = tlb{}
	e.hinted = false
	clear(e.tables[:])
	e.current = nil
	clear(e.fast[:])
	clear(e.recent[:])
}

func (e *Engine) Begin() {
	if e.current != nil {
		for _, t := range e.tables {
			if t != nil {
				t.space = nil
			}
		}
		e.current = nil
	}
	clear(e.table.pages[:])
	if e.hinted {
		clear(e.table.hints[:])
	}
}

// Keep pipeline stages from evicting each other's data translations on
// every context switch. Only a serial engine may borrow a private mapping
// across turns. Fork, COW and protection changes advance Space.Version.
func (e *Engine) BeginSpace(m *memory.Space) {
	if e.shared != nil || m.Traps != nil || m.HasSecrets() {
		e.Begin()
		return
	}
	t := e.current
	if t == nil || t.space != m {
		t = e.selectTable(m)
		e.current = t
	}
	if t.space != m {
		t.run = 0
	}
	if t.space != m || t.version != m.Version {
		clear(t.pages[:])
		if e.hinted {
			clear(t.hints[:])
		}
		t.space, t.version = m, m.Version
	}
}

func (e *Engine) selectTable(m *memory.Space) *spaceTable {
	for _, t := range e.tables {
		if t != nil && t.space == m {
			return t
		}
	}
	slot := &e.tables[e.victim]
	e.victim = (e.victim + 1) % len(e.tables)
	if *slot == nil {
		*slot = new(spaceTable)
	}
	return *slot
}

func (e *Engine) activeTable() *tlb {
	if e.current != nil {
		return &e.current.tlb
	}
	return &e.table
}

func (e *Engine) serial(i *x.Inst) bool {
	// Only a private single-vCPU engine can lower locked arithmetic
	// as a regular read and write. Parallel slots serialize in the kernel.
	if e.shared == nil && i.MemBytes != 0 {
		switch i.Op {
		case x.ADD, x.SUB, x.AND, x.OR, x.XOR, x.INC, x.DEC, x.CMPXCHG:
			return false
		}
	}
	if i.Op == x.SYSCALL || i.Op == x.XCHG && i.MemBytes != 0 {
		return true
	}
	for _, p := range i.Prefix {
		if p == 0 {
			break
		}
		if p&0xff == x.PrefixLOCK {
			return true
		}
	}
	return false
}

func recentIndex(base uint64) uint64 { return (base>>12 ^ base>>20) & 255 }

// Drop only page metadata under pressure. Native links and fast entries
// still refer to immutable code until Close retires the entire arena.
func (e *Engine) evictPage() *codePage {
	var victim, prev *codePage
	var base uint64
	// Sample a bounded number of versions, preferring untranslated pages.
	left := 8
sample:
	for addr, head := range e.pages {
		var parent *codePage
		for p := head; p != nil; p = p.next {
			victim, prev, base = p, parent, addr
			left--
			if p.offsets == nil && p.split == nil || left == 0 {
				break sample
			}
			parent = p
		}
	}
	if prev != nil {
		prev.next = victim.next
	} else if victim.next != nil {
		e.pages[base] = victim.next
	} else {
		delete(e.pages, base)
	}
	if cached := &e.recent[recentIndex(base)]; cached.page == victim {
		cached.page = nil
	}
	clear(victim.visits[:])
	return victim
}

func (e *Engine) lookup(m Memory, pc, identity uint64) (block, bool) {
	if e.arena.Full() {
		e.Close()
	}
	base := pc &^ 4095
	cached := &e.recent[recentIndex(base)]
	if cached.base != base || cached.identity != identity || cached.page == nil {
		src := m.FetchPage(base)
		if src == nil {
			return block{}, false
		}
		page := e.pages[base]
		for page != nil && page.data != *src {
			page = page.next
		}
		if page == nil {
			if e.pageCount == pageLimit {
				page = e.evictPage()
			} else {
				if e.pages == nil {
					e.pages = make(map[uint64]*codePage)
				}
				page = &codePage{visits: new([4096]uint8)}
				e.pageCount++
			}
			*page = codePage{data: *src, next: e.pages[base], visits: page.visits}
			e.pages[base] = page
		}
		cached.base, cached.identity, cached.page = base, identity, page
	}
	// Count cold entry points without allocating a block or a map entry
	// for every instruction interpreted while a trace warms up.
	page := cached.page
	offset := uint16(pc & 4095)
	if page.visits[offset] < compileThreshold {
		page.visits[offset]++
		if page.visits[offset] < compileThreshold {
			return block{}, false
		}
	}
	if offset > 4096-15 {
		if _, err := x86.Decode(page.data[offset:]); err != nil {
			return e.splitInstruction(m, pc, page), true
		}
	}
	if b, ok := page.offsets[offset]; ok {
		return b, true
	}
	var b block
	if e.shared == nil || !e.shared.compile(e, m, pc, &b, page.visits) {
		e.compile(page, pc, &b, &e.arena, page.visits)
	}
	if page.offsets == nil {
		page.offsets = make(map[uint16]block)
	}
	page.offsets[offset] = b
	if b.entry != 0 && e.shared == nil {
		e.resolve(page, offset, b)
	}
	return b, true
}

// An instruction spanning two pages cannot be a direct target of a
// translation keyed by the first page alone. Only inspect the second page
// at an actual entry point, using FetchPage so a failed probe cannot fault.
func (e *Engine) splitInstruction(m Memory, pc uint64, p *codePage) block {
	off := uint16(pc & 4095)
	next := m.FetchPage(memory.Down(pc) + memory.PageSize)
	if next == nil {
		return block{}
	}
	var raw [15]byte
	n := copy(raw[:], p.data[off:])
	copy(raw[n:], next[:])
	if b, ok := p.split[splitKey{off, raw}]; ok {
		return b
	}
	i, err := x86.Decode(raw[:])
	if err != nil || i.Len <= n || e.serial(&i) {
		return block{}
	}
	start := time.Now()
	e.block[0] = insn{pc, i}
	var b block
	e.publish(&b, &e.arena, 1, nil)
	e.CompileNanos += uint64(time.Since(start))
	if b.entry == 0 {
		return b
	}
	if p.split == nil {
		p.split = make(map[splitKey]block)
	}
	p.split[splitKey{off, raw}] = b
	return b
}

func (e *Engine) compile(page *codePage, pc uint64, b *block, arena *jit.Arena, visits *[4096]uint8) {
	start := time.Now()
	n := 0
	base := pc &^ 4095
	for n < len(e.block) && pc-base < 4096 {
		// End before an existing same-page successor so the emitter can
		// link it without re-decoding its instructions or folding flags
		// across the budget check. Other slots can warm shared entries.
		off := uint16(pc - base)
		if n != 0 && (visits[off] >= compileThreshold || e.shared != nil) && page.offsets[off].entry != 0 {
			break
		}
		i := &e.block[n].inst
		err := x86.DecodeInto(&page.data, pc, i)
		if err != nil || e.serial(i) || pc+uint64(i.Len)-base > 4096 {
			break
		}
		e.block[n].pc = pc
		n++
		pc += uint64(i.Len)
		if i.Op == x.RET {
			break
		}
		rel, direct := i.Args[0].(x.Rel)
		if !direct {
			if i.Op == x.CALL || i.Op == x.JMP {
				break
			}
			continue
		}
		target := pc + uint64(rel)
		if n > 12 || target == e.block[0].pc {
			break
		}
		// Use observed successors when both paths are on this page.
		// Never specialize a shared translation to a particular outcome.
		if i.Op == x.CALL || i.Op == x.JMP {
			pc = target
		} else if target-base < 4096 {
			taken, fall := visits[target&4095], visits[pc&4095]
			if pc-base >= 4096 || taken > fall || taken == fall && rel < 0 {
				pc = target
			}
		}
		if pc-base >= 4096 || visits[pc&4095] == 0 {
			break
		}
	}
	if n != 0 {
		offsets := page.offsets
		if e.shared != nil && arena == &e.arena {
			offsets = nil
		}
		e.publish(b, arena, n, offsets)
	}
	e.CompileNanos += uint64(time.Since(start))
}

func (e *Engine) publish(b *block, arena *jit.Arena, n int, offsets map[uint16]block) {
	e.compiler.targets, e.compiler.entry = offsets, arena.Next()
	e.prepareHints()
	code, count := e.compiler.emit(e.block[:n], e.shared != nil)
	e.compiler.targets = nil
	if count != 0 {
		b.entry = arena.Publish(code)
		if b.entry != 0 {
			b.count = uint8(count)
			e.Compiled++
		}
		if arena == &e.arena && arena.Full() && b.entry == 0 {
			e.Close()
		}
	}
}

func translationTag(addr uint64) uint64 {
	if runtime.GOARCH == "amd64" {
		// The bias is fixed within a slot. The biased page number is always
		// odd, even when adding the bias wraps the address through zero.
		page := addr >> 12
		return (page + (page & 255) + 1) << 12
	}
	// The slot already encodes bits 12..19. Removing them guarantees
	// that an empty tag cannot match even the highest virtual page.
	return ^(addr &^ 0xfffff)
}

func (e *Engine) fill(m Memory) bool {
	t := e.activeTable()
	addr, size, write := t.addr, t.size, t.write != 0
	t.size = 0
	// A fused stack range can straddle two pages. Let the interpreter
	// access the first operand before touching any later page.
	if size > memory.PageSize-(addr&memory.Mask) {
		return false
	}
	cur := e.current
	private := write && cur != nil && cur.space == m && cur.version == cur.space.Version
	ptr := m.Pointer(addr, size, write)
	if ptr == 0 {
		return false
	}
	line := &t.pages[addr>>12&255]
	tag, bias := translationTag(addr), uint64(ptr)-addr
	if runtime.GOARCH == "amd64" {
		bias = uint64(ptr) - (addr & memory.Mask)
	}
	if write {
		// A COW fault retires the old read translation for this page.
		if line.readTag == tag && line.read != bias {
			line.readTag = 0
		}
		line.writeTag, line.write = tag, bias
		// A detached page can have read hints at several instruction PCs,
		// even when the indexed read slot has already been displaced.
		if e.hinted && (cur == nil || cur.version != cur.space.Version) {
			clear(t.hints[0][:])
		}
		if private {
			// Pointer can only detach the page just translated. All other
			// entries remain valid if the table was current on entry.
			cur.version = cur.space.Version
			if line.readTag == 0 && cur.space.PageAt(addr).Prot&memory.Read != 0 {
				line.readTag, line.read = tag, bias
			}
		}
	} else {
		line.readTag, line.read = tag, bias
	}
	return true
}

// Run stops at the first instruction that needs the interpreter. A page
// identity is stable until the next mapping change or executable store.
func (e *Engine) Run(c *x86.CPU, m Memory, budget int) int {
	n, _ := e.RunUntilFallback(c, m, budget)
	return n
}

// RunUntilFallback distinguishes a cold or faulting instruction from a
// compiled block that would cross the end of this time slice. A caller
// with too little budget for even one block must still make progress.
func (e *Engine) RunUntilFallback(c *x86.CPU, m Memory, budget int) (int, bool) {
	id := m.CodeIdentity()
	n, misses := 0, 0
	for n < budget {
		pc := c.RIP
		fast := &e.fast[(pc^pc>>15)&32767]
		if fast.pc != pc || fast.identity != id {
			b, ok := e.lookup(m, pc, id)
			if !ok {
				break
			}
			*fast = fastEntry{pc, id, b.entry, uint64(b.count)}
		}
		if fast.entry == 0 {
			break
		}
		if int(fast.count) > budget-n {
			return n, n == 0
		}
		t := e.activeTable()
		if runtime.GOARCH == "arm64" && e.shared != nil {
			t.parallel = 0
			if _, ok := m.(*memory.View); ok {
				t.parallel = 1
			}
		}
		t.fast = &e.fast
		t.identity = id
		t.budget = uint64(min(nativeWindow, budget-n))
		done := enter(fast.entry, c, t)
		n += done
		if cur := e.current; hintSlots != 0 && cur != nil && cur.run < hintThreshold {
			if done >= nativeWindow/16 {
				cur.run += done
			} else {
				cur.run = 0
			}
		}
		if done > 0 {
			e.Blocks += t.blocks
			misses = 0
		}
		if t.size != 0 {
			misses++
			if !e.fill(m) || misses > 2 {
				break
			}
		} else if done == 0 {
			break
		}
	}
	return n, n < budget
}

func stackIndependent(r x.Reg) bool {
	return r >= x.EAX && r <= x.R15 && r != x.ESP && r != x.RSP
}

// Both emitters preserve the translated stack pointer across this group.
func stackGroup(block []insn) (n, end int) {
	op := block[0].inst.Op
	push := op == x.PUSH

	for k := 0; k < len(block) && n < 15; k++ {
		i := &block[k].inst
		if i.DataSize == 16 {
			break
		}
		if !push && i.Op == x.RET && i.Args[0] == nil {
			n++
			end = k + 1
			break
		}
		r, ok := i.Args[0].(x.Reg)
		if i.Op != op {
			// Register-only instructions in a prologue can run before the
			// deferred update to RSP as long as neither operand observes it.
			if push && (i.Op == x.MOV || i.Op == x.XOR) {
				dst, _ := i.Args[0].(x.Reg)
				src, _ := i.Args[1].(x.Reg)
				if stackIndependent(dst) && stackIndependent(src) {
					continue
				}
			}
			break
		}
		if !ok || r < x.RAX || r > x.R15 || r == x.RSP {
			break
		}
		n++
		end = k + 1
	}
	return n, end
}
