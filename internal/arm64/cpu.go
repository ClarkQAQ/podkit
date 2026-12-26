// Package arm64 implements the AArch64 user-mode instruction set.
package arm64

import "errors"

var (
	ErrSyscall    = errors.New("arm64: syscall")
	ErrFault      = errors.New("arm64: memory fault")
	ErrIllegal    = errors.New("arm64: illegal instruction")
	ErrBreakpoint = errors.New("arm64: breakpoint")
)

type Memory interface {
	Read(addr uint64, dst []byte) bool
	Write(addr uint64, src []byte) bool
}

// CPU stores guest state. X[31] is SP, and NZCV occupies bits 31:28.
type CPU struct {
	X             [32]uint64
	PC            uint64
	NZCV          uint64
	V             [32][16]byte
	TLS           uint64
	FPCR, FPSR    uint64
	ExclusiveAddr uint64
	ExclusiveData [16]byte
	ExclusiveSize uint8
	scratch       [64]byte
}

// Step executes one instruction. Faults retain the faulting PC.
func (c *CPU) Step(op uint32, m Memory) error {
	var err error
	switch op >> 25 & 15 {
	case 8, 9:
		err = c.immediate(op)
	case 5, 13:
		err = c.register(op)
	case 10, 11:
		return c.control(op, m)
	case 4, 6, 12, 14:
		err = c.memory(op, m)
	case 7, 15:
		err = c.simd(op)
	default:
		return ErrIllegal
	}
	if err == nil {
		c.PC += 4
	}
	return err
}

func (c *CPU) reg(n uint32) uint64 {
	if n == 31 {
		return 0
	}
	return c.X[n]
}

func (c *CPU) put(n uint32, value uint64) {
	if n != 31 {
		c.X[n] = value
	}
}

func width(op uint32) uint32         { return 32 + (op>>31)*32 }
func mask(n uint32) uint64           { return uint64(1)<<n - 1 }
func sext(v uint64, n uint32) uint64 { return uint64(int64(v<<(64-n)) >> (64 - n)) }

const (
	negative = 1 << 31
	zero     = 1 << 30
	carry    = 1 << 29
	overflow = 1 << 28
)

func (c *CPU) cond(code uint32) bool {
	f := c.NZCV
	var ok bool
	switch code >> 1 & 7 {
	case 0:
		ok = f&zero != 0
	case 1:
		ok = f&carry != 0
	case 2:
		ok = f&negative != 0
	case 3:
		ok = f&overflow != 0
	case 4:
		ok = f&(carry|zero) == carry
	case 5:
		ok = (f^f<<3)&negative == 0
	case 6:
		ok = (f^f<<3)&negative == 0 && f&zero == 0
	case 7:
		return true
	}
	return ok != (code&1 != 0)
}
