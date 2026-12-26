#include "textflag.h"

TEXT ·readPKRU(SB),NOSPLIT,$0-4
	XORL CX, CX
	BYTE $0x0f
	BYTE $0x01
	BYTE $0xee
	MOVL AX, ret+0(FP)
	RET

TEXT ·writePKRU(SB),NOSPLIT,$0-4
	MOVL rights+0(FP), AX
	XORL CX, CX
	XORL DX, DX
	BYTE $0x0f
	BYTE $0x01
	BYTE $0xef
	RET
