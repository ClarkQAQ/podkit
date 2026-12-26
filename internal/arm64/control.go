package arm64

import "time"

func (c *CPU) control(op uint32, m Memory) error {
	next := c.PC + 4
	switch {
	case op&0x7c000000 == 0x14000000: // B, BL
		if op>>31 != 0 {
			c.X[30] = next
		}
		next = c.PC + sext(uint64(op), 26)<<2
	case op&0xff000010 == 0x54000000:
		if c.cond(op) {
			next = c.PC + sext(uint64(op>>5), 19)<<2
		}
	case op&0x7e000000 == 0x34000000:
		nz := c.reg(op&31)&mask(width(op)) != 0
		if nz == (op&(1<<24) != 0) {
			next = c.PC + sext(uint64(op>>5), 19)<<2
		}
	case op&0x7e000000 == 0x36000000:
		bit := op>>26&32 | op>>19&31
		if uint32(c.reg(op&31)>>bit)&1 == op>>24&1 {
			next = c.PC + sext(uint64(op>>5), 14)<<2
		}
	case op&0xfffffc1f == 0xd61f0000, op&0xfffffc1f == 0xd63f0000, op&0xfffffc1f == 0xd65f0000:
		target := c.reg(op >> 5 & 31)
		if op&(1<<21) != 0 {
			c.X[30] = next
		}
		next = target
	case op == 0xd4000001:
		c.PC = next
		c.ExclusiveSize = 0
		return ErrSyscall
	case op&0xffe0001f == 0xd4200000:
		return ErrBreakpoint
	case op&0xfffff01f == 0xd503201f: // Hints including BTI and PAC hints
	case op&0xfffff01f == 0xd503301f:
		if op>>5&7 == 2 {
			c.ExclusiveSize = 0
		}
	case op&0xfff00000 == 0xd5300000:
		var v uint64
		switch op & 0xffffffe0 {
		case 0xd5380000: // MIDR_EL1, virtual ARMv8 processor
			v = 0x000f0000
		case 0xd53800a0: // MPIDR_EL1, sanitized affinity
			v = 1 << 31
		case 0xd53800c0: // REVIDR_EL1
			v = 0
		case 0xd5380400: // ID_AA64PFR0_EL1: AArch64, FP and AdvSIMD
			v = 0x11
		case 0xd53bd040:
			v = c.TLS
		case 0xd53bd060:
			v = 0
		case 0xd53b4400:
			v = c.FPCR
		case 0xd53b4420:
			v = c.FPSR
		case 0xd53b4200:
			v = c.NZCV
		case 0xd53b0020:
			v = 0x8444c004
		case 0xd53b00e0:
			v = 4
		case 0xd53be000:
			v = 1_000_000_000
		case 0xd53be020, 0xd53be040:
			v = uint64(time.Now().UnixNano())
		default:
			// Linux exposes the remaining ID_AA64* registers in CRm 4..7.
			// Do not inherit optional instruction sets from the host.
			if op&0xfffffc00 != 0xd5380400 {
				return ErrIllegal
			}
		}
		c.put(op&31, v)
	case op&0xfff00000 == 0xd5100000:
		v := c.reg(op & 31)
		switch op & 0xffffffe0 {
		case 0xd51bd040:
			c.TLS = v
		case 0xd51b4400:
			c.FPCR = v
		case 0xd51b4420:
			c.FPSR = v
		case 0xd51b4200:
			c.NZCV = v & 0xf0000000
		default:
			return ErrIllegal
		}
	case op&0xffffffe0 == 0xd50b7420: // DC ZVA
		if !m.Write(c.reg(op&31)&^63, zeroBlock[:]) {
			return ErrFault
		}
	case op&0xffffffe0 == 0xd50b7b20, op&0xffffffe0 == 0xd50b7520, op&0xffffffe0 == 0xd50b7a20, op&0xffffffe0 == 0xd50b7e20:
	default:
		return ErrIllegal
	}
	c.PC = next
	return nil
}

var zeroBlock [64]byte
