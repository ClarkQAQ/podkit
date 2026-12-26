package x86

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"

	x "golang.org/x/arch/x86/x86asm"
)

// Decoded instructions have no guest pointers. Comparing every instruction
// byte makes concurrent sharing, overlapping entry points and code writes safe.
type decoded struct {
	inst x.Inst
	raw  [15]byte
}

func (d *decoded) matches(src []byte) bool {
	if d == nil {
		return false
	}
	// Only the low instruction-length bytes participate in this comparison.
	if len(src) >= 8 && d.inst.Len <= 8 {
		return (binary.LittleEndian.Uint64(d.raw[:])^binary.LittleEndian.Uint64(src))<<(uint(8-d.inst.Len)*8) == 0
	}
	return len(src) >= d.inst.Len && bytes.Equal(d.raw[:d.inst.Len], src[:d.inst.Len])
}

// Two programs can occupy the same virtual address, as can unrelated hot
// loops in different libraries. Keep a displaced entry without locking.
const decodeBits = 16

var decodes [1 << decodeBits]struct {
	first, second atomic.Pointer[decoded]
}

// Cold PCs often repeat an encoding from another address. Hash the opcode
// and likely ModRM byte, skipping the displacement of direct branches. Only
// matches and withDisplacement decide whether the candidate can be reused.
const encodingBits = 12

var encodings [1 << encodingBits]atomic.Pointer[decoded]

func encodingSlot(raw [15]byte) *atomic.Pointer[decoded] {
	op := raw[0]
	key := uint32(binary.LittleEndian.Uint16(raw[:]))
	switch {
	case op&0xf0 == 0x50 || op == 0xc3, // PUSH, POP, RET
		op&0xf0 == 0x70 || op == 0xe8 || op == 0xe9 || op == 0xeb:
		key = uint32(op)
	case op&0xf0 == 0x40 && raw[1]&0xf0 != 0x50: // REX, opcode, ModRM
		key |= uint32(raw[2]) << 16
	}
	return &encodings[key*0x9e3779b1>>(32-encodingBits)]
}

// A trailing PC-relative displacement is signed and affects just one
// operand. Require an exact match up to that field and copy before patching.
func (d *decoded) withDisplacement(raw [15]byte) *decoded {
	if d == nil || d.inst.PCRel == 0 {
		return nil
	}
	off, size := d.inst.PCRelOff, d.inst.PCRel
	if off+size != d.inst.Len || !bytes.Equal(d.raw[:off], raw[:off]) {
		return nil
	}
	var disp int32
	switch size {
	case 1:
		disp = int32(int8(raw[off]))
	case 4:
		disp = int32(binary.LittleEndian.Uint32(raw[off:]))
	default:
		return nil
	}
	next := &decoded{inst: d.inst, raw: raw}
	for k, arg := range next.inst.Args {
		switch v := arg.(type) {
		case x.Rel:
			next.inst.Args[k] = x.Rel(disp)
			return next
		case x.Mem:
			if v.Base == x.RIP {
				v.Disp = int64(disp)
				next.inst.Args[k] = v
				return next
			}
		case nil:
			return nil
		}
	}
	return nil
}

// x86asm does not yet name the two protection-key instructions.
const (
	readPKRU x.Op = 0x10000 + iota
	writePKRU
)

func decode(src []byte) (x.Inst, error) {
	if len(src) >= 3 && src[0] == 0x0f && src[1] == 1 && src[2]&0xfe == 0xee {
		return x.Inst{Op: readPKRU + x.Op(src[2]&1), Len: 3, Mode: 64, AddrSize: 64}, nil
	}
	// With CET disabled, ENDBR and register-form RDSSPD/RDSSPQ are NOPs.
	// In particular, RDSSP leaves the entire destination register unchanged.
	if len(src) >= 4 && src[0] == 0xf3 {
		off := 1
		if src[off]&0xf0 == 0x40 {
			off++
		}
		if len(src) >= off+3 && src[off] == 0x0f && src[off+1] == 0x1e {
			if modrm := src[off+2]; modrm&0xf8 == 0xc8 || modrm&0xfe == 0xfa {
				return x.Inst{Op: x.NOP, Len: off + 3, Mode: 64, AddrSize: 64}, nil
			}
		}
	}
	i, err := x.Decode(src, 64)
	// x86asm represents an incomplete multi-byte instruction as a prefix.
	if i.Op == 0 && err == nil && len(src) < 15 {
		return x.Inst{}, x.ErrTruncated
	}
	if err != nil || i.Op == 0 || i.Len > 15 {
		return x.Inst{}, ErrIllegal
	}
	for _, p := range i.Prefix {
		if p == 0 {
			break
		}
		if p&x.PrefixInvalid != 0 {
			return x.Inst{}, ErrIllegal
		}
	}
	return i, nil
}

// Decode decodes the first instruction of a complete byte sequence.
func Decode(src []byte) (x.Inst, error) {
	i, err := decode(src)
	if err != nil {
		return x.Inst{}, ErrIllegal
	}
	return i, nil
}

// DecodeInPage decodes a JIT lookahead from an already validated code
// page. Never request bytes from the next page for speculative execution.
func DecodeInPage(page *[4096]byte, pc uint64) (x.Inst, error) {
	var i x.Inst
	err := DecodeInto(page, pc, &i)
	return i, err
}

// DecodeInto lets the JIT fill a trace in place. Only a successful
// decode can replace the instruction in the destination slot.
func DecodeInto(page *[4096]byte, pc uint64, out *x.Inst) error {
	if off := pc & 4095; off > 4096-15 {
		i, err := Decode(page[off:])
		if err == nil {
			*out = i
		}
		return err
	}
	d, err := decodePage(nil, pc, page)
	if err == nil {
		*out = d.inst
	}
	return err
}

func DecodeAt(m Memory, pc uint64) (x.Inst, error) {
	d, err := decodeAt(m, pc)
	if err != nil {
		return x.Inst{}, err
	}
	return d.inst, nil
}

type codePages interface{ FetchPage(addr uint64) *[4096]byte }

func decodeAt(m Memory, pc uint64) (*decoded, error) {
	var page *[4096]byte
	if pages, ok := m.(codePages); ok {
		page = pages.FetchPage(pc &^ 4095)
	}
	return decodePage(m, pc, page)
}

func decodePage(m Memory, pc uint64, p *[4096]byte) (*decoded, error) {
	slot := &decodes[(pc^pc>>decodeBits)&uint64(len(decodes)-1)]
	first := slot.first.Load()
	var src []byte
	if p != nil {
		src = p[pc&4095:]
		if first.matches(src) {
			return first, nil
		}
		if second := slot.second.Load(); second.matches(src) {
			return second, nil
		}
	}
	d, err := decodeMiss(m, pc, src, first)
	if err != nil || d == first {
		return d, err
	}
	if first != nil {
		slot.second.Store(first)
	}
	slot.first.Store(d)
	return d, nil
}

func decodeMiss(m Memory, pc uint64, src []byte, first *decoded) (*decoded, error) {
	if len(src) >= 15 {
		raw := [15]byte(src)
		slot := encodingSlot(raw)
		candidate := slot.Load()
		if candidate.matches(raw[:]) {
			return candidate, nil
		}
		if d := candidate.withDisplacement(raw); d != nil {
			return d, nil
		}
		d := fastInteger(raw)
		if d == nil {
			i, err := decode(raw[:])
			if err != nil {
				return nil, ErrIllegal
			}
			d = &decoded{inst: i, raw: raw}
		}
		slot.Store(d)
		return d, nil
	}

	// Fetch across a page boundary only if this instruction needs more bytes.
	var raw [15]byte
	n := copy(raw[:], src)
	// An unchanged prefix needs no new decode until either a byte differs
	// or we have validated the entire instruction across the page boundary.
	if first != nil && n < first.inst.Len && bytes.Equal(raw[:n], first.raw[:n]) {
		for n < first.inst.Len {
			b, ok := m.FetchByte(pc + uint64(n))
			if !ok {
				return nil, ErrFault
			}
			raw[n] = b
			n++
			if b != first.raw[n-1] {
				break
			}
		}
	}
	for {
		if n != 0 {
			if first.matches(raw[:n]) {
				return first, nil
			}
			if i, err := decode(raw[:n]); err == nil {
				return &decoded{inst: i, raw: raw}, nil
			} else if err != x.ErrTruncated {
				return nil, ErrIllegal
			}
		}
		if n == len(raw) {
			return nil, ErrIllegal
		}
		b, ok := m.FetchByte(pc + uint64(n))
		if !ok {
			return nil, ErrFault
		}
		raw[n] = b
		n++
	}
}
