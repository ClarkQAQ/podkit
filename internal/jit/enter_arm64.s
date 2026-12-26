#include "textflag.h"
#include "funcdata.h"

// Keep X0-X7, X12-X13, X19-X23, X25 and X29-X31 of the guest, all guest vectors and
// NZCV resident until the chain hits a miss, fallback or the run limit.
TEXT ·invoke(SB), NOSPLIT, $176-32
	NO_LOCAL_POINTERS
	STP (R19,R20), 8(RSP)
	STP (R21,R22), 24(RSP)
	STP (R23,R24), 40(RSP)
	STP (R25,R26), 56(RSP)
	FSTPD (F8,F9), 72(RSP)
	FSTPD (F10,F11), 88(RSP)
	FSTPD (F12,F13), 104(RSP)
	FSTPD (F14,F15), 120(RSP)
	MRS FPCR,R1
	MRS FPSR,R2
	STP (R1,R2),136(RSP)
	MOVD entry+0(FP), R3
	MOVD c+8(FP), R0
	MOVD t+16(FP), R4
	MOVD R27,152(RSP)
	MOVD R4,R8
	MOVD 8224(R4),R6
	// Reserve at most 2048 minus one full block in the low bits of X6.
	// The remaining budget stays in the frame across native windows.
	MOVD ZR,160(RSP)
	CMP $1984,R6
	BLS first
	SUB $1984,R6,R5
	MOVD R5,160(RSP)
	MOVD $1984,R6
first:
	ADD $2048,R6
	MOVD 792(R0),R2
	AND $0x07c00000,R2,R2
	EOR R1,R2,R5
	CBZ R5,fpready
	MSR R2,FPCR
fpready:
	MOVD 800(R0),R1
	MSR R1,FPSR
	MOVD 264(R0),R1
	MSR R1,NZCV
	LDP 0(R0),(R9,R10)
	LDP 16(R0),(R11,R12)
	LDP 32(R0),(R13,R14)
	LDP 48(R0),(R15,R16)
	LDP 96(R0),(R17,R19)
	LDP 152(R0),(R20,R21)
	LDP 168(R0),(R22,R23)
	LDP 232(R0),(R24,R25)
	MOVD 248(R0),R26
	MOVD 184(R0),R7
	MOVD 200(R0),R27
	FLDPQ 272(R0),(F0,F1)
	FLDPQ 304(R0),(F2,F3)
	FLDPQ 336(R0),(F4,F5)
	FLDPQ 368(R0),(F6,F7)
	FLDPQ 400(R0),(F8,F9)
	FLDPQ 432(R0),(F10,F11)
	FLDPQ 464(R0),(F12,F13)
	FLDPQ 496(R0),(F14,F15)
	FLDPQ 528(R0),(F16,F17)
	FLDPQ 560(R0),(F18,F19)
	FLDPQ 592(R0),(F20,F21)
	FLDPQ 624(R0),(F22,F23)
	FLDPQ 656(R0),(F24,F25)
	FLDPQ 688(R0),(F26,F27)
	FLDPQ 720(R0),(F28,F29)
	FLDPQ 752(R0),(F30,F31)
resume:
	CALL (R3)
	// Only refill on budget exhaustion. A miss needs the Go memory path.
	// Keep NZCV live and revalidate the next PC before chaining.
	TBNZ $11,R6,leave
	MOVD 160(RSP),R2
	CBZ R2,leave
	MOVD 8192(R4),R3
	CBNZ R3,leave
	EOR R1>>14,R1,R3
	UBFX $2,R3,$14,R3
	MOVD 8216(R4),R5
	ADD R3<<4,R5,R3
	LDP (R3),(R5,R3)
	EOR R1,R5,R5
	CBNZ R5,leave
	CBZ R3,leave
	// Preserve the block count and charge any overshoot to the next window.
	SUB $1984,R2,R5
	TBNZ $63,R5,partial
	MOVD R5,160(RSP)
	ADD $1984,R6
	B resume
partial:
	MOVD ZR,160(RSP)
	ADD R2,R6,R6
	TBNZ $11,R6,resume
leave:
	SUB $1,R1,R1
	MRS NZCV,R2
	STP (R1,R2),256(R0)
	STP (R9,R10),0(R0)
	STP (R11,R12),16(R0)
	STP (R13,R14),32(R0)
	STP (R15,R16),48(R0)
	STP (R17,R19),96(R0)
	STP (R20,R21),152(R0)
	STP (R22,R23),168(R0)
	STP (R24,R25),232(R0)
	MOVD R26,248(R0)
	MOVD R7,184(R0)
	MOVD R27,200(R0)
	FSTPQ (F0,F1),272(R0)
	FSTPQ (F2,F3),304(R0)
	FSTPQ (F4,F5),336(R0)
	FSTPQ (F6,F7),368(R0)
	FSTPQ (F8,F9),400(R0)
	FSTPQ (F10,F11),432(R0)
	FSTPQ (F12,F13),464(R0)
	FSTPQ (F14,F15),496(R0)
	FSTPQ (F16,F17),528(R0)
	FSTPQ (F18,F19),560(R0)
	FSTPQ (F20,F21),592(R0)
	FSTPQ (F22,F23),624(R0)
	FSTPQ (F24,F25),656(R0)
	FSTPQ (F26,F27),688(R0)
	FSTPQ (F28,F29),720(R0)
	FSTPQ (F30,F31),752(R0)
	MRS FPSR,R1
	MOVD R1,800(R0)
	LDP 136(RSP),(R1,R2)
	MSR R2,FPSR
	MRS FPCR,R3
	EOR R1,R3,R3
	CBZ R3,restored
	MSR R1,FPCR
restored:
	MOVD 152(RSP),R27
	MOVD 8208(R4),R7
	ADD R6>>12,R7,R7
	MOVD R7,8208(R4)
	AND $4095,R6,R6
	MOVD 8224(R4),R5
	ADD $2048,R5
	MOVD 160(RSP),R1
	SUB R1,R5,R5
	SUB R6,R5,R5
	MOVD R5,ret+24(FP)
	FLDPD 72(RSP),(F8,F9)
	FLDPD 88(RSP),(F10,F11)
	FLDPD 104(RSP),(F12,F13)
	FLDPD 120(RSP),(F14,F15)
	LDP 8(RSP),(R19,R20)
	LDP 24(RSP),(R21,R22)
	LDP 40(RSP),(R23,R24)
	LDP 56(RSP),(R25,R26)
	RET

#ifdef GOOS_darwin
#define CACHE_STEP 64
#else
#define CACHE_STEP 4
#endif

// A copied range may be writable at one address and executable at another.
// Both aliases have the same offset within a physical page.
TEXT ·flushAlias(SB), NOSPLIT|NOFRAME, $0-24
	MOVD rw+0(FP), R0
	MOVD rx+8(FP), R1
	MOVD size+16(FP), R2
	ADD R0,R2,R2
	SUB R0,R1,R1
#ifdef GOOS_darwin
	AND $-64,R0,R0
#endif
	MOVD R0,R3
data:
	WORD $0xd50b7b23 // DC CVAU, X3
	ADD $CACHE_STEP, R3
	CMP R2, R3
	BLO data
	DSB $11
inst:
	ADD R1,R0,R3
	WORD $0xd50b7523 // IC IVAU, X3
	ADD $CACHE_STEP, R0
	CMP R2, R0
	BLO inst
	DSB $11
	ISB $15
	RET
