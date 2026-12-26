#include "textflag.h"
#include "go_asm.h"

TEXT ·signalPKEntry(SB),NOSPLIT,$0-28
	LEAQ pkhandler<>(SB), AX
	MOVQ AX, handler+0(FP)
	LEAQ pkrestorer<>(SB), AX
	MOVQ AX, restorer+8(FP)
	MOVL $13, AX
	MOVL $9, CX
	CPUID
	MOVL BX, offset+16(FP)
	MOVL AX, size+20(FP)
	MOVL $1, AX
	CPUID
	TESTL $0x8000000, CX
	JZ noXSAVE
	XORL CX, CX
	XGETBV
	MOVL AX, xcr0+24(FP)
	RET
noXSAVE:
	MOVL $0, xcr0+24(FP)
	RET

// The kernel passes ucontext_t in RDX. Inspect it without calling Go from
// the signal stack. Stack and fpstate addresses are relative to the mapping.
TEXT pkhandler<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ ·signalPKData(SB), R8
	MOVQ DX, R9
	MOVQ SP, AX
	SUBQ R8, AX
	MOVQ AX, pkFrame_sp(R8)
	MOVQ 0(R9), AX
	MOVQ AX, pkFrame_flags(R8)
	XORL CX, CX
	BYTE $0x0f
	BYTE $0x01
	BYTE $0xee // RDPKRU
	MOVQ AX, pkFrame_handlerPKRU(R8)
	MOVQ 224(R9), R10
	MOVQ R10, AX
	SUBQ R8, AX
	MOVQ AX, pkFrame_fp(R8)
	MOVL 464(R10), AX
	MOVQ AX, pkFrame_magic(R8)
	MOVL 468(R10), AX
	MOVQ AX, pkFrame_extended(R8)
	MOVQ 472(R10), AX
	MOVQ AX, pkFrame_features(R8)
	MOVL 480(R10), AX
	MOVQ AX, pkFrame_xstateSize(R8)
	TESTQ $1, pkFrame_flags(R8)
	JZ done
	MOVQ 512(R10), BX
	MOVQ BX, pkFrame_present(R8)
	MOVL (R10)(AX*1), BX
	MOVQ BX, pkFrame_trailer(R8)
	MOVQ pkFrame_offset(R8), CX
	TESTQ CX, CX
	JZ done
	MOVL (R10)(CX*1), BX
	MOVQ BX, pkFrame_savedPKRU(R8)

	CMPQ pkFrame_mode(R8), $const_pkModified
	JNE cleared
	MOVL pkFrame_keyMask(R8), DX
	NOTL DX
	ANDL DX, (R10)(CX*1)
cleared:
	CMPQ pkFrame_mode(R8), $const_pkClearBit
	JNE legacy
	ANDQ $-513, 512(R10)
legacy:
	CMPQ pkFrame_mode(R8), $const_pkLegacy
	JNE null
	MOVL $0, (R10)(AX*1)
null:
	CMPQ pkFrame_mode(R8), $const_pkNull
	JNE invalid
	MOVQ $0, 224(R9)
invalid:
	CMPQ pkFrame_mode(R8), $const_pkInvalid
	JNE done
	MOVQ $1, 520(R10)
done:
	RET

TEXT pkrestorer<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ $15, AX // rt_sigreturn
	SYSCALL
	UD2

TEXT ·signalPKRoundtrip(SB),NOSPLIT,$0-12
	MOVQ state+0(FP), DI
	MOVL $512, AX
	XORL DX, DX
	XSAVE64 (DI)
	XORL AX, AX
	XORL CX, CX
	XORL DX, DX
	BYTE $0x0f
	BYTE $0x01
	BYTE $0xef // WRPKRU
	MOVL $512, AX
	XRSTOR64 (DI)
	XORL CX, CX
	BYTE $0x0f
	BYTE $0x01
	BYTE $0xee // RDPKRU
	MOVL AX, ret+8(FP)
	RET
