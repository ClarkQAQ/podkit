package jit

import (
	"encoding/binary"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
)

const (
	exclusiveAddr = uint32(unsafe.Offsetof(arm64.CPU{}.ExclusiveAddr))
	exclusiveData = uint32(unsafe.Offsetof(arm64.CPU{}.ExclusiveData))
	exclusiveSize = uint32(unsafe.Offsetof(arm64.CPU{}.ExclusiveSize))
)

// If a run-time assumption fails, return before this instruction retires.
func (b *compiler) guard(cc byte) {
	ok := b.jump8(0x70 | cc)
	if b.n != 0 {
		b.retire(b.n)
	}
	b.imm(0, b.pc)
	b.ins(0xc3)
	b.bind8(ok)
}

func (b *compiler) clearReservation() {
	b.ins(0xc6, 0x87)
	b.word(exclusiveSize)
	b.ins(0)
}

// TSO provides acquire loads. Fence release stores to also order a
// following acquire load. Reservations survive exits and task switches.
func (b *compiler) exclusive(op uint32) bool {
	load, ordered := op&(1<<22) != 0, op&(1<<23) != 0
	rs := op >> 16 & 31
	if (ordered || load) && rs != 31 {
		return false
	}
	a := access{rt: op & 31, rn: op >> 5 & 31, size: op >> 30}
	if load {
		a.kind = 1
	}
	size := byte(a.bytes())
	b.flagEnd = 0
	b.win = memoryWindow{}
	b.bias = 0
	b.load(0, a.rn, true)
	if size != 1 {
		b.ins(0xa8, size-1) // TEST AL,mask
		b.guard(4)
	}
	if !load && !ordered {
		b.ins(0x48, 0x3b, 0x87)
		b.word(exclusiveAddr)
		b.guard(4)
		b.ins(0x80, 0xbf)
		b.word(exclusiveSize)
		b.ins(size)
		b.guard(4)
	}
	b.translate(a, a.bytes(), 0)
	if size != 1 {
		b.ins(0x41, 0xf6, 0xc1, size-1) // TEST R9B,mask
		b.guard(4)
	}
	if ordered {
		b.accessReg(a, a.rt, 0)
		if !load {
			b.ins(0x0f, 0xae, 0xf0) // MFENCE
		}
		return true
	}
	if load {
		b.ins(0x48, 0x89, 0x87)
		b.word(exclusiveAddr)
		b.accessReg(a, a.rt, 0)
		switch a.size {
		case 0:
			b.ins(0x88, 0x87)
		case 1:
			b.ins(0x66, 0x89, 0x87)
		case 2:
			b.ins(0x89, 0x87)
		case 3:
			b.ins(0x48, 0x89, 0x87)
		}
		b.word(exclusiveData)
		b.ins(0xc6, 0x87)
		b.word(exclusiveSize)
		b.ins(size)
		return true
	}
	// The read and write TLB entries must identify the same guest page
	// and the same backing before we attempt a host read-modify-write.
	b.ins(0x48, 0x8b, 0x0c, 0x16, 0x48, 0x3b, 0x4c, 0x16, 24)
	b.guard(4)
	b.ins(0x48, 0x8b, 0x4c, 0x16, 8, 0x48, 0x3b, 0x4c, 0x16, 16)
	b.guard(4)
	b.load(1, a.rt, false)
	b.ins(0x48, 0x8b, 0x87)
	b.word(exclusiveData)
	// LOCK CMPXCHG [R9],CX, using only the reserved width.
	b.ins(0xf0)
	switch a.size {
	case 0:
		b.ins(0x41, 0x0f, 0xb0, 0x09)
	case 1:
		b.ins(0x66, 0x41, 0x0f, 0xb1, 0x09)
	case 2:
		b.ins(0x41, 0x0f, 0xb1, 0x09)
	case 3:
		b.ins(0x49, 0x0f, 0xb1, 0x09)
	}
	b.ins(0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0) // SETNE AL; MOVZX EAX,AL
	b.clearReservation()
	b.store(0, rs, false)
	return true
}

func (b *compiler) broadcast(op uint32) bool {
	dst := vectorOffset/8 + (op&31)*2
	if op&0xbfe0fc00 == 0x0e000c00 { // DUP from a general register
		size := op >> 16 & 31
		if size == 0 || size&(size-1) != 0 || size > 8 || size == 8 && op>>30&1 == 0 {
			return false
		}
		b.load(0, op>>5&31, false)
		if size < 8 {
			switch size {
			case 1:
				b.ins(0x0f, 0xb6, 0xc0)
			case 2:
				b.ins(0x0f, 0xb7, 0xc0)
			case 4:
				b.ins(0x89, 0xc0)
			}
			b.imm(1, ^uint64(0)/(1<<(size*8)-1))
			b.ins(0x48, 0x0f, 0xaf, 0xc1)
		}
	} else {
		// Modified immediates excluding ORR/BIC do not read any register.
		mode := op >> 12 & 15
		if mode < 12 && mode&1 != 0 {
			return false
		}
		var c arm64.CPU
		if c.Step(op, nil) != nil {
			return false
		}
		b.imm(0, binary.LittleEndian.Uint64(c.V[op&31][:]))
	}
	b.store(0, dst, false)
	if op>>30&1 == 0 {
		b.ins(0x31, 0xc0)
	}
	b.store(0, dst+1, false)
	return true
}
