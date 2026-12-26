package x86

import (
	"errors"

	x "golang.org/x/arch/x86/x86asm"
)

var errSerial = errors.New("x86: atomic operation requires serial execution")

// StepParallel executes one instruction against a borrowed page table.
// Traps and atomic operations are retried by the scheduler after all other
// CPUs stop. On failure the architectural state still precedes the step.
func (c *CPU) StepParallel(m Memory) error {
	d, err := decodeAt(m, c.RIP)
	if err != nil {
		return err
	}
	i := &d.inst
	if i.Op == x.SYSCALL {
		return ErrSyscall
	}
	switch i.Op {
	case writePKRU, x.XSAVE, x.XSAVE64, x.XRSTOR, x.XRSTOR64:
		return errSerial
	}
	if i.Op == x.XCHG && i.MemBytes != 0 {
		return errSerial
	}
	for _, p := range i.Prefix {
		if p == 0 {
			break
		}
		if p&0xff == x.PrefixLOCK {
			return errSerial
		}
	}
	before := *c
	if err := c.Execute(i, m); err != nil {
		*c = before
		return err
	}
	return nil
}
