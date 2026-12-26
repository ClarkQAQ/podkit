// Package x86 implements the x86-64 Linux user-mode instruction set.
package x86

import (
	"errors"
	"math/bits"

	x "golang.org/x/arch/x86/x86asm"
)

var (
	ErrProtection = errors.New("x86: general protection fault")
	ErrSyscall    = errors.New("x86: syscall")
	ErrFault      = errors.New("x86: memory fault")
	ErrIllegal    = errors.New("x86: illegal instruction")
	ErrBreakpoint = errors.New("x86: breakpoint")
	ErrDivide     = errors.New("x86: division error")
)

type Memory interface {
	Read(addr uint64, dst []byte) bool
	Write(addr uint64, src []byte) bool
	FetchByte(addr uint64) (byte, bool)
}

// CPU contains only guest state. R follows the ModRM register numbering.
type CPU struct {
	R                   [16]uint64
	RIP, RFLAGS, FS, GS uint64
	XMM                 [16][16]byte
	MXCSR               uint32
	FCW, FSW            uint16
	ST                  [8][10]byte
	FTW                 uint8
	PKRU                uint32
	TSC                 uint64
	scratch             [16]byte
}

// Step executes one instruction, or one iteration of a REP instruction.
func (c *CPU) Step(m Memory) error {
	d, err := decodeAt(m, c.RIP)
	if err != nil {
		return err
	}
	return c.Execute(&d.inst, m)
}

// Execute executes an already decoded instruction at RIP. The Linux scheduler
// serializes instruction execution and therefore also LOCK read-modify-writes.
func (c *CPU) Execute(i *x.Inst, m Memory) error {
	s := instruction{CPU: c, Inst: i, m: m, next: c.RIP + uint64(i.Len)}
	flags := c.RFLAGS
	a, b := i.Args[0], i.Args[1]
	switch i.Op {
	case x.MOV, x.MOVZX, x.MOVNTI:
		s.write(a, s.read(b))
	case x.MOVSX, x.MOVSXD:
		s.write(a, uint64(signed(s.read(b), s.width(b))))
	case x.LEA:
		s.write(a, s.addr(b.(x.Mem)))
	case x.ADD, x.SUB, x.ADC, x.SBB, x.INC, x.DEC, x.AND, x.OR, x.XOR, x.CMP, x.TEST, x.NOT, x.NEG, x.XCHG, x.XADD, x.CMPXCHG:
		s.arithmetic()
	case x.CMPXCHG8B, x.CMPXCHG16B:
		s.cmpxchgPair()
	case x.MUL, x.IMUL:
		s.mul()
	case x.DIV, x.IDIV:
		s.div()
	case x.SHL, x.SHR, x.SAR, x.SHLD, x.SHRD, x.ROL, x.ROR, x.RCL, x.RCR:
		s.shift()
	case x.BT, x.BTC, x.BTR, x.BTS:
		s.bitTest()
	case x.BSF, x.BSR, x.TZCNT, x.LZCNT, x.POPCNT:
		s.count()
	case x.BSWAP, x.MOVBE:
		if b == nil {
			b = a
		}
		s.write(a, bits.ReverseBytes64(s.read(b))>>(64-s.width(a)))
	case x.CBW, x.CWDE, x.CDQE:
		c.set(ax, i.DataSize, uint64(signed(c.R[ax], i.DataSize/2)))
	case x.CWD, x.CDQ, x.CQO:
		c.set(dx, i.DataSize, uint64(signed(c.R[ax], i.DataSize)>>63))
	case x.JMP:
		s.next = s.read(a)
	case x.JA, x.JAE, x.JB, x.JBE, x.JE, x.JG, x.JGE, x.JL, x.JLE, x.JNE, x.JNO, x.JNP, x.JNS, x.JO, x.JP, x.JS:
		if c.cond(i.Op) {
			s.next = s.read(a)
		}
	case x.JRCXZ, x.JECXZ, x.LOOP, x.LOOPE, x.LOOPNE:
		s.loop()
	case x.CMOVA, x.CMOVAE, x.CMOVB, x.CMOVBE, x.CMOVE, x.CMOVG, x.CMOVGE, x.CMOVL, x.CMOVLE, x.CMOVNE, x.CMOVNO, x.CMOVNP, x.CMOVNS, x.CMOVO, x.CMOVP, x.CMOVS:
		v := s.read(b)
		if c.cond(i.Op) {
			s.write(a, v)
		} else if s.width(a) == 32 {
			s.write(a, s.read(a))
		}
	case x.SETA, x.SETAE, x.SETB, x.SETBE, x.SETE, x.SETG, x.SETGE, x.SETL, x.SETLE, x.SETNE, x.SETNO, x.SETNP, x.SETNS, x.SETO, x.SETP, x.SETS:
		var v uint64
		if c.cond(i.Op) {
			v = 1
		}
		s.write(a, v)
	case x.PUSH, x.POP, x.PUSHF, x.PUSHFQ, x.POPF, x.POPFQ, x.CALL, x.RET, x.LEAVE:
		s.stack()
	case x.MOVSB, x.MOVSW, x.MOVSD, x.MOVSQ, x.CMPSB, x.CMPSW, x.CMPSD, x.CMPSQ, x.STOSB, x.STOSW, x.STOSD, x.STOSQ, x.LODSB, x.LODSW, x.LODSD, x.LODSQ, x.SCASB, x.SCASW, x.SCASD, x.SCASQ:
		s.stringOp()
	case x.CLC:
		c.RFLAGS &^= CF
	case x.STC:
		c.RFLAGS |= CF
	case x.CMC:
		c.RFLAGS ^= CF
	case x.CLD:
		c.RFLAGS &^= DF
	case x.STD:
		c.RFLAGS |= DF
	case x.LAHF:
		s.putReg(x.AH, c.RFLAGS&0xd5|2)
	case x.SAHF:
		c.RFLAGS = c.RFLAGS&^0xd5 | c.R[ax]>>8&0xd5
	case readPKRU:
		if uint32(c.R[cx]) != 0 {
			return ErrProtection
		}
		c.R[ax], c.R[dx] = uint64(c.PKRU), 0
	case writePKRU:
		if uint32(c.R[cx]) != 0 || uint32(c.R[dx]) != 0 {
			return ErrProtection
		}
		c.setPKRU(m, uint32(c.R[ax]))
	case x.XGETBV:
		if uint32(c.R[cx]) != 0 {
			return ErrProtection
		}
		c.R[ax], c.R[dx] = XStateMask, 0
	case x.XSETBV:
		return ErrProtection
	case x.XSAVE, x.XSAVE64, x.XRSTOR, x.XRSTOR64:
		s.xstate()
	case x.CPUID:
		c.cpuid()
	case x.RDTSC, x.RDTSCP:
		c.TSC += 100
		c.R[ax], c.R[dx] = uint64(uint32(c.TSC)), c.TSC>>32
		if i.Op == x.RDTSCP {
			c.R[cx] = 0
		}
	case x.RDFSBASE:
		s.write(a, c.FS)
	case x.RDGSBASE:
		s.write(a, c.GS)
	case x.WRFSBASE:
		c.FS = s.read(a)
	case x.WRGSBASE:
		c.GS = s.read(a)
	case x.NOP, x.PAUSE, x.LFENCE, x.SFENCE, x.MFENCE, x.PREFETCHNTA, x.PREFETCHT0, x.PREFETCHT1, x.PREFETCHT2, x.PREFETCHW, x.CLFLUSH, x.FNOP, x.FWAIT:
	case x.INT:
		if a == x.Imm(3) {
			return ErrBreakpoint
		}
		return ErrIllegal
	case x.ICEBP:
		return ErrBreakpoint
	case x.SYSCALL:
		c.RIP = s.next
		c.R[cx], c.R[11] = c.RIP, c.RFLAGS
		return ErrSyscall
	default:
		s.vector()
	}
	if s.err != nil {
		c.RFLAGS = flags
		return s.err
	}
	c.RIP = s.next
	return nil
}
