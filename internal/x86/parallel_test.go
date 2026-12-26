package x86

import (
	"errors"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestParallelStepTrapAndRetry(t *testing.T) {
	m := memory.New(1)
	if !m.Map(0, memory.PageSize, memory.Read|memory.Write|memory.Exec, false) ||
		!m.Map(4096, memory.PageSize, memory.Read|memory.Write, false) ||
		!m.Write(0, []byte{
			0x48, 0xff, 0xc0, // INC RAX
			0x48, 0x89, 0x07, // MOV [RDI], RAX
			0xf0, 0x48, 0x01, 0x07, // LOCK ADD [RDI], RAX
			0x48, 0x87, 0x07, // XCHG [RDI], RAX
			0x0f, 0x05, // SYSCALL
		}) {
		t.Fatal("setup")
	}
	var c CPU
	c.R[di] = 4096
	v := m.View()
	if err := c.StepParallel(&v); err != nil || c.R[ax] != 1 || c.RIP != 3 {
		t.Fatalf("register operation failed: %v", err)
	}
	for _, want := range []error{ErrFault, errSerial, errSerial, ErrSyscall} {
		v = m.View()
		before := c
		if err := c.StepParallel(&v); !errors.Is(err, want) || c != before {
			t.Fatalf("rip=%#x err=%v want=%v changed=%t", before.RIP, err, want, c != before)
		}
		if err := c.Step(m); err != nil && !(want == ErrSyscall && err == ErrSyscall) {
			t.Fatalf("serial retry: %v", err)
		}
	}
	if c.R[ax] != 2 || m.Uint64(4096) != 1 {
		t.Fatalf("rax=%d data=%d", c.R[ax], m.Uint64(4096))
	}
}
