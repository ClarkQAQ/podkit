package x86

import (
	"math/bits"

	x "golang.org/x/arch/x86/x86asm"
)

const (
	CF              = 1 << 0
	PF              = 1 << 2
	AF              = 1 << 4
	ZF              = 1 << 6
	SF              = 1 << 7
	DF              = 1 << 10
	OF              = 1 << 11
	arithmeticFlags = CF | PF | AF | ZF | SF | OF
)

func (c *CPU) flag(bit uint64, value bool) {
	if value {
		c.RFLAGS |= bit
	} else {
		c.RFLAGS &^= bit
	}
}
func (c *CPU) szp(v uint64, n int) {
	f := c.RFLAGS &^ (SF | ZF | PF)
	f |= (v >> (n - 1) & 1) << 7
	if v&mask(n) == 0 {
		f |= ZF
	}
	f |= uint64(bits.OnesCount8(byte(v))&1^1) << 2
	c.RFLAGS = f
}

func (c *CPU) add(a, b, carry uint64, n int) uint64 {
	v, cf := bits.Add64(a, b&mask(n), carry)
	sign := uint64(1) << (n - 1)
	c.szp(v, n)
	c.flag(CF, cf != 0 || v > mask(n))
	c.flag(AF, (a^b^v)&AF != 0)
	c.flag(OF, (a^v)&(b^v)&sign != 0)
	return v
}

func (c *CPU) sub(a, b, borrow uint64, n int) uint64 {
	v, cf := bits.Sub64(a, b&mask(n), borrow)
	sign := uint64(1) << (n - 1)
	c.szp(v, n)
	c.flag(CF, cf != 0)
	c.flag(AF, (a^b^v)&AF != 0)
	c.flag(OF, (a^v)&(a^b)&sign != 0)
	return v
}

func (c *CPU) cond(op x.Op) bool {
	f := c.RFLAGS
	switch op {
	case x.JA, x.SETA, x.CMOVA:
		return f&(CF|ZF) == 0
	case x.JAE, x.SETAE, x.CMOVAE:
		return f&CF == 0
	case x.JB, x.SETB, x.CMOVB:
		return f&CF != 0
	case x.JBE, x.SETBE, x.CMOVBE:
		return f&(CF|ZF) != 0
	case x.JE, x.SETE, x.CMOVE:
		return f&ZF != 0
	case x.JNE, x.SETNE, x.CMOVNE:
		return f&ZF == 0
	case x.JG, x.SETG, x.CMOVG:
		return ((f^f>>4)&SF | f&ZF) == 0
	case x.JGE, x.SETGE, x.CMOVGE:
		return (f^f>>4)&SF == 0
	case x.JL, x.SETL, x.CMOVL:
		return (f^f>>4)&SF != 0
	case x.JLE, x.SETLE, x.CMOVLE:
		return ((f^f>>4)&SF | f&ZF) != 0
	case x.JNO, x.SETNO, x.CMOVNO:
		return f&OF == 0
	case x.JO, x.SETO, x.CMOVO:
		return f&OF != 0
	case x.JNP, x.SETNP, x.CMOVNP:
		return f&PF == 0
	case x.JP, x.SETP, x.CMOVP:
		return f&PF != 0
	case x.JNS, x.SETNS, x.CMOVNS:
		return f&SF == 0
	case x.JS, x.SETS, x.CMOVS:
		return f&SF != 0
	}
	return false
}
