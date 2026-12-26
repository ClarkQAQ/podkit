#include "textflag.h"

TEXT ·invoke(SB), NOSPLIT, $8-32
	MOVQ entry+0(FP), AX
	MOVQ c+8(FP), DI
	MOVQ t+16(FP), SI
	MOVQ 0(DI), R10
	MOVQ 8(DI), R12
	MOVL 8224(SI), R11
	SHLL $16, R11
	LEAQ miss<>(SB), R13
	MOVQ R13, 0(SP)
	MOVQ 16(DI), R13

	// R15 starts at !Z. BL holds C. R8B holds V | N<<1, allowing N=Z=1.
	MOVL 264(DI), BX
	SHRL $28, BX
	MOVL BX, R15
	SHRL $2, R15
	NOTL R15
	ANDL $1, R15
	MOVL BX, R8
	ANDL $1, R8
	MOVL BX, CX
	SHRL $2, CX
	ANDL $2, CX
	ORL CX, R8
	SHRL $1, BX
	ANDL $1, BX

	CALL AX
	MOVQ R13, 16(DI)
	MOVQ R10, 0(DI)
	MOVQ R12, 8(DI)
	MOVQ AX, 256(DI)

	// N = sign(R15) | R8[1], Z = R15 == 0.
	MOVL R8, CX
	ANDL $1, CX
	LEAL (CX)(BX*2), CX
	SHRL $1, R8
	XORL DX, DX
	TESTQ R15, R15
	SETEQ DL
	LEAL (CX)(DX*4), CX
	SHRQ $63, R15
	ORL R8, R15
	LEAL (CX)(R15*8), CX
	SHLL $28, CX
	MOVQ CX, 264(DI)

	MOVWLZX R11, CX
	ADDQ CX, 8208(SI)
	SARL $16, R11
	MOVL 8224(SI), DX
	SUBL R11, DX
	MOVQ DX, ret+24(FP)
	RET

// DX is the faulting PC and AX the guest address. CX packs the partial
// block's instruction count and access request.
TEXT miss<>(SB), NOSPLIT|NOFRAME, $0
	MOVQ AX, 8200(SI)
	MOVQ DX, AX
	MOVWLZX CX, DX
	MOVQ DX, 8192(SI)
	ANDL $0xffff0000, CX
	JE stop
	DECL CX
	SUBL CX, R11
stop:
	RET

