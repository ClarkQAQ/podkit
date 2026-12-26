package x86

import x "golang.org/x/arch/x86/x86asm"

// fastInteger accepts long-mode integer instructions with an optional REX.
// Other prefixes and forms use the full x86asm decoder.
func fastInteger(raw [15]byte) *decoded {
	var rex byte
	off := 0
	if raw[0]&0xf0 == 0x40 {
		rex = raw[0]
		off++
	}
	op, modrm := raw[off], raw[off+1]
	group := [...]x.Op{x.ADD, x.OR, x.ADC, x.SBB, x.AND, x.SUB, x.XOR, x.CMP}
	var kind x.Op
	var regDest, imm bool
	var srcWidth int
	switch {
	case op&0xf8 == 0xb8 && rex&6 == 0:
		kind = x.MOV
	case op&0xfc == 0x88:
		kind, regDest = x.MOV, op&2 != 0
	case op == 0x8d && modrm < 0xc0:
		kind, regDest = x.LEA, true
	case op == 0x0f && modrm&0xf6 == 0xb6 && rex != 0x40: // MOVZX or MOVSX
		regDest = true
		srcWidth = 1 + int(modrm&1)
		kind = x.MOVZX
		if modrm&8 != 0 {
			kind = x.MOVSX
		}
		off++
		modrm = raw[off+1]
	case op == 0x63:
		kind, regDest, srcWidth = x.MOVSXD, true, 4
	case op < 0x40 && op&4 == 0: // arithmetic r/m,reg and reg,r/m
		kind, regDest = group[op>>3], op&2 != 0
	case op == 0x83 || op&0xfe == 0x80:
		kind, imm = group[modrm>>3&7], true
	case op&0xfe == 0xc6 && modrm&0x38 == 0:
		kind, imm = x.MOV, true
	case op&0xfe == 0xf6 && modrm&0x38 == 0:
		kind, imm = x.TEST, true
	case op&0xfe == 0x84:
		kind = x.TEST
	default:
		return nil
	}
	byteOp := op&1 == 0 && op&0xf8 != 0xb8
	if byteOp {
		if rex != 0 {
			return nil
		}
		srcWidth = 1
	}
	d := &decoded{raw: raw}
	i := &d.inst
	i.Mode, i.AddrSize, i.DataSize = 64, 64, 32
	i.Op, i.Opcode = kind, uint32(raw[off])<<24
	gpr := x.EAX
	if rex&8 != 0 {
		i.DataSize, gpr = 64, x.RAX
	}
	mode, rm := modrm>>6, modrm&7
	if rex != 0 {
		i.Prefix[0] = x.Prefix(rex)
		if rex != 0x40 && (rex&2 == 0 || mode != 3 && rm == 4) {
			i.Prefix[0] |= x.PrefixImplicit
		}
	}
	off++
	if op&0xf8 == 0xb8 {
		i.Args[0] = gpr + x.Reg(op&7|rex&1<<3)
		if i.DataSize == 64 {
			i.Args[1] = x.Imm(le.Uint64(raw[off:]))
		} else {
			i.Args[1] = x.Imm(int32(le.Uint32(raw[off:])))
		}
		i.Len = off + i.DataSize/8
		return d
	}
	i.Opcode |= uint32(modrm) << 16
	off++
	var arg x.Arg
	if mode == 3 {
		base := gpr
		switch srcWidth {
		case 1:
			base = x.AL
			if rex != 0 && (rm >= 4 || rex&1 != 0) {
				base += 4 // REX skips AH, CH, DH and BH
			}
		case 2:
			base = x.AX
		case 4:
			base = x.EAX
		}
		arg = base + x.Reg(rm|rex&1<<3)
	} else {
		i.MemBytes = i.DataSize / 8
		if srcWidth != 0 {
			i.MemBytes = srcWidth
		} else if kind == x.LEA {
			i.MemBytes = 0
		}
		var m x.Mem
		if rm == 4 {
			sib := raw[off]
			off++
			i.Opcode |= uint32(sib) << 8
			rm = sib & 7
			m.Scale = 1 << (sib >> 6)
			if index := sib>>3&7 | rex&2<<2; index != 4 {
				m.Index = x.RAX + x.Reg(index)
			}
		} else if mode == 0 && rm == 5 {
			i.PCRelOff, i.PCRel = off, 4
			m.Base = x.RIP
		}
		if mode != 0 || rm != 5 {
			m.Base = x.RAX + x.Reg(rm|rex&1<<3)
		}
		switch {
		case mode == 1:
			m.Disp = int64(int8(raw[off]))
			off++
		case mode == 2 || rm == 5:
			m.Disp = int64(int32(le.Uint32(raw[off:])))
			off += 4
		}
		arg = m
	}
	if op == 0x0f {
		i.Opcode = 0x0f000000 | i.Opcode>>8
	} else if byteOp {
		gpr = x.AL
	}
	reg := gpr + x.Reg(modrm>>3&7|rex&4<<1)
	switch {
	case imm:
		i.Args[0] = arg
		if byteOp {
			i.Args[1] = x.Imm(raw[off])
			off++
		} else if op == 0x83 {
			i.Args[1] = x.Imm(int8(raw[off]))
			off++
		} else {
			i.Args[1] = x.Imm(int32(le.Uint32(raw[off:])))
			off += 4
		}
	case regDest:
		i.Args[0], i.Args[1] = reg, arg
	default:
		i.Args[0], i.Args[1] = arg, reg
	}
	i.Len = off
	return d
}
