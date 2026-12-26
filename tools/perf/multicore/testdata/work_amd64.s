#include "textflag.h"

// iterations, thread count, checksum, completed
GLOBL work(SB), NOPTR, $32

TEXT _start(SB), NOSPLIT|NOFRAME, $0
	LEAQ work(SB), R12
	MOVQ R12, SI
	XORL DI, DI
	MOVL $16, DX
	XORL AX, AX
	SYSCALL // read
	CMPQ AX, $16
	JNE fail

	MOVQ 8(R12), R13
	DECQ R13
	JZ compute
clone:
	MOVL $0x10f00, DI // CLONE_THREAD|SIGHAND|FILES|FS|VM
	XORL SI, SI
	XORL DX, DX
	XORL R10, R10
	XORL R8, R8
	MOVL $56, AX
	SYSCALL
	TESTQ AX, AX
	JS fail
	JZ compute
	DECQ R13
	JNZ clone

compute:
	MOVQ (R12), R14
	LEAQ 1(R13), BX
loop:
	MOVQ BX, CX
	SHLQ $13, CX
	XORQ CX, BX
	MOVQ BX, CX
	SHRQ $7, CX
	XORQ CX, BX
	MOVQ BX, CX
	SHLQ $17, CX
	XORQ CX, BX
	DECQ R14
	JNZ loop

	LOCK
	ADDQ BX, 16(R12)
	LOCK
	INCQ 24(R12)
	TESTQ R13, R13
	JZ join
	MOVL $60, AX
	XORL DI, DI
	SYSCALL // exit
join:
	MOVQ 24(R12), AX
	CMPQ AX, 8(R12)
	JNE join
	MOVL $1, AX
	MOVL $1, DI
	LEAQ 16(R12), SI
	MOVL $8, DX
	SYSCALL // write
	XORL DI, DI
	JMP end
fail:
	MOVL $1, DI
end:
	MOVL $231, AX
	SYSCALL // exit_group
