package jit

func (b *compiler) float(op uint32) bool {
	rd, rn, rm := op&31, op>>5&31, op>>16&31
	d, n, m := vectorOffset/8+rd*2, vectorOffset/8+rn*2, vectorOffset/8+rm*2
	switch {
	case op&0xffe08000 == 0x1f400000: // FMADD Dd,Dn,Dm,Da
		// Multiplication by a power of two is exact away from underflow
		// and overflow. Keep true fused rounding on all other inputs.
		b.ins(0x48, 0x8b, 0x87)
		b.word(n * 8)
		b.ins(0x48, 0xc1, 0xe0, 12)
		scale := b.jump8(0x74)
		b.ins(0x48, 0x8b, 0x87)
		b.word(m * 8)
		b.ins(0x48, 0xc1, 0xe0, 12)
		b.guard(4)
		b.bind8(scale)
		b.ins(0xf2, 0x0f, 0x10, 0x87)
		b.word(n * 8)
		b.ins(0xf2, 0x0f, 0x59, 0x87)
		b.word(m * 8)
		b.ins(0x66, 0x48, 0x0f, 0x7e, 0xc0) // MOVQ RAX,XMM0
		b.ins(0x48, 0xc1, 0xe8, 52, 0x25)
		b.word(2047)
		b.ins(0x83, 0xe8, 2, 0x3d)
		b.word(2044)
		b.guard(6) // product exponent in 2..2046
		b.ins(0xf2, 0x0f, 0x58, 0x87)
		b.word(vectorOffset + (op>>10&31)*16)
		b.ins(0x66, 0x0f, 0x2e, 0xc0)
		b.guard(11) // propagate NaNs in the interpreter
		b.ins(0xf3, 0x0f, 0x7f, 0x87)
		b.word(d * 8)
		return true
	case op&0xfffefc00 == 0x1e620000 || op&0xfffffc00 == 0x9e620000: // SCVTF, UCVTF to D
		b.load(0, rn, false)
		if op>>31 == 0 {
			if op>>16&1 != 0 {
				b.ins(0x89, 0xc0)
			} else {
				b.ins(0x48, 0x63, 0xc0)
			}
		}
		b.ins(0xf2, 0x48, 0x0f, 0x2a, 0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc0)
	case op&0xfffffc00 == 0x9eaf0000:
		b.load(0, rn, false)
		b.store(0, d+1, false)
		return true
	case op&0xfffffc00 == 0x9eae0000:
		b.load(0, n+1, false)
		b.store(0, rd, false)
		return true
	case op&0xfffffc00 == 0x9e670000 || op&0xfffffc00 == 0x1e270000:
		b.load(0, rn, false)
		if op>>31 == 0 {
			b.ins(0x89, 0xc0)
		}
	case op&0xfffffc00 == 0x9e660000 || op&0xfffffc00 == 0x1e260000:
		b.load(0, n, false)
		if op>>31 == 0 {
			b.ins(0x89, 0xc0)
		}
		b.store(0, rd, false)
		return true
	case op&0xffbffc00 == 0x1e204000:
		b.load(0, n, false)
		if op>>22&1 == 0 {
			b.ins(0x89, 0xc0)
		}
	case op&0xffe0fc00 == 0x4ea01c00:
		b.ins(0xf3, 0x0f, 0x6f, 0x87)
		b.word(n * 8)
		if rn != rm {
			b.ins(0xf3, 0x0f, 0x6f, 0x8f)
			b.word(m * 8)
			b.ins(0x66, 0x0f, 0xeb, 0xc1)
		}
		b.ins(0xf3, 0x0f, 0x7f, 0x87)
		b.word(d * 8)
		return true
	case op&0xffe0fc00 == 0x7e602c00: // UQSUB H
		b.ins(0x0f, 0xb7, 0x87)
		b.word(n * 8)
		b.ins(0x0f, 0xb7, 0x8f)
		b.word(m * 8)
		b.ins(0x29, 0xc8, 0x73, 12, 0x31, 0xc0, 0x81, 0x8f)
		b.word(tlsOffset + 16)
		b.word(1 << 27)
	case op&0xffa0fc07 == 0x1e202000: // FCMP, FCMPE
		if op>>22&1 != 0 {
			b.ins(0xf2)
		} else {
			b.ins(0xf3)
		}
		b.ins(0x0f, 0x10, 0x87)
		b.word(n * 8)
		if op&8 != 0 {
			b.ins(0x0f, 0x57, 0xc9)
		}
		if op>>22&1 != 0 {
			b.ins(0x66)
		}
		if op&8 != 0 {
			b.ins(0x0f, 0x2e, 0xc1)
		} else {
			b.ins(0x0f, 0x2e, 0x87)
			b.word(m * 8)
		}
		// UCOMIS sets PF, CF and ZF on unordered inputs. Test PF first.
		unordered := b.jump8(0x7a)
		less := b.jump8(0x72)
		equal := b.jump8(0x74)
		b.setFlags(2)
		greaterDone := b.jump8(0xeb)
		b.bind8(less)
		b.setFlags(8)
		lessDone := b.jump8(0xeb)
		b.bind8(equal)
		b.setFlags(6)
		equalDone := b.jump8(0xeb)
		b.bind8(unordered)
		b.setFlags(3)
		if op&16 != 0 {
			b.ins(0x83, 0x8f)
			b.word(tlsOffset + 16)
			b.ins(1)
		}
		b.bind8(equalDone)
		b.bind8(greaterDone)
		b.bind8(lessDone)
		return true
	default:
		return false
	}
	b.store(0, d, false)
	b.ins(0x31, 0xc0)
	b.store(0, d+1, false)
	return true
}
