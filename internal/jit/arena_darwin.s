#include "textflag.h"

TEXT self<>(SB),NOSPLIT,$0-0
	JMP libc_mach_task_self(SB)
GLOBL ·machSelf(SB),RODATA,$8
DATA ·machSelf(SB)/8,$self<>(SB)

// Adapt (task, target, size, source, cur, max) to mach_vm_remap.
// Use VM_FLAGS_ANYWHERE, share the backing object and VM_INHERIT_NONE.
#ifdef GOARCH_arm64
TEXT remap<>(SB),NOSPLIT,$0-0
	SUB $32, RSP
	STP (R4, R5), (RSP)
	MOVD $2, R7
	MOVD R7, 16(RSP)
	MOVD R3, R6
	MOVD ZR, R3
	MOVD $1, R4
	MOVD R0, R5
	MOVD ZR, R7
	CALL libc_mach_vm_remap(SB)
	ADD $32, RSP
	RET
#else
TEXT remap<>(SB),NOSPLIT|NOFRAME,$0-0
	SUBQ $40, SP
	MOVQ CX, (SP)
	MOVQ $0, 8(SP)
	MOVQ R8, 16(SP)
	MOVQ R9, 24(SP)
	MOVQ $2, 32(SP)
	XORL CX, CX
	MOVL $1, R8
	MOVL DI, R9
	CALL libc_mach_vm_remap(SB)
	ADDQ $40, SP
	RET
#endif
GLOBL ·machRemap(SB),RODATA,$8
DATA ·machRemap(SB)/8,$remap<>(SB)

TEXT deallocate<>(SB),NOSPLIT,$0-0
	JMP libc_mach_vm_deallocate(SB)
GLOBL ·machDeallocate(SB),RODATA,$8
DATA ·machDeallocate(SB)/8,$deallocate<>(SB)
