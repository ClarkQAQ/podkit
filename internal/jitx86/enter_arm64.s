#include "textflag.h"
#include "go_asm.h"
#include "funcdata.h"

// X19-X26 hold guest RAX through RDI. Stay in native code while the next
// entry has a matching PC and immutable address-space identity.
TEXT ·enter(SB), NOSPLIT, $80-32
	NO_LOCAL_POINTERS
	STP (R19,R20), 8(RSP)
	STP (R21,R22), 24(RSP)
	STP (R23,R24), 40(RSP)
	STP (R25,R26), 56(RSP)
	MOVD entry+0(FP), R8
	MOVD R27, 72(RSP)
	MOVD cpu+8(FP), R0
	// R27 carries NZCV (C = !CF), the parity byte and AF at bit 12.
	MOVD 136(R0), R2
	UBFX $2, R2, $1, R27
	EOR $1, R27
	UBFX $4, R2, $1, R3
	BFI $12, R3, $1, R27
	UBFX $6, R2, $2, R3
	BFI $30, R3, $2, R27
	UBFX $11, R2, $1, R3
	BFI $28, R3, $1, R27
	EOR $1, R2, R3
	BFI $29, R3, $1, R27
	LDP (R0), (R19,R20)
	LDP 16(R0), (R21,R22)
	LDP 32(R0), (R23,R24)
	LDP 48(R0), (R25,R26)
	MOVD table+16(FP), R1
	// X17 counts up from -budget. X14 holds guest R8.
	MOVD tlb_budget(R1), R17
	MOVD 64(R0), R14
	MOVD ZR, R15
	NEG R17, R17
	// Guest R12 and R13 stay in R13 and R16. R11 returns the retired count.
	LDP 96(R0), (R13,R16)
loop:
	CALL (R8)
	CBZ R11, done
	ADD $1, R15
	ADDS R11, R17
	BGE done
	MOVD tlb_size(R1), R2
	CBNZ R2, done
	EOR R12>>15, R12, R3
	AND $32767, R3
	MOVD tlb_identity(R1), R7
	MOVD tlb_fast(R1), R4
	ADD R3<<5, R4, R4
	LDP (R4), (R5,R6)
	LDP fastEntry_entry(R4), (R8,R4)
	CMP R12, R5
	BNE done
	CMP R7, R6
	BNE done
	CBZ R8, done
	ADDS R17, R4, R4
	BLE loop
done:
	MOVD R14, 64(R0)
	STP (R13,R16), 96(R0)
	MOVD 136(R0), R2
	UBFX $29, R27, $1, R3
	EOR $1, R3
	BFI $0, R3, $1, R2
	UBFX $12, R27, $1, R3
	BFI $4, R3, $1, R2
	UBFX $30, R27, $2, R3
	BFI $6, R3, $2, R2
	UBFX $28, R27, $1, R3
	BFI $11, R3, $1, R2
	EOR R27>>4, R27, R3
	EOR R3>>2, R3
	EON R3>>1, R3
	BFI $2, R3, $1, R2
	STP (R12,R2), 128(R0)
	MOVD 72(RSP), R27
	STP (R19,R20), (R0)
	STP (R21,R22), 16(R0)
	STP (R23,R24), 32(R0)
	STP (R25,R26), 48(R0)
	LDP 8(RSP), (R19,R20)
	LDP 24(RSP), (R21,R22)
	LDP 40(RSP), (R23,R24)
	LDP 56(RSP), (R25,R26)
	MOVD R15, tlb_blocks(R1)
	MOVD tlb_budget(R1), R2
	ADD R2, R17
	MOVD R17, ret+24(FP)
	RET
