#include "textflag.h"
#include "go_asm.h"

// DI, SI point to the guest CPU and TLB. AX carries guest flags between
// operations: AH is in LAHF layout, AL is the overflow bit.
TEXT ·enter(SB), NOSPLIT, $8-32
    MOVQ entry+0(FP), DX
    MOVQ cpu+8(FP), DI
    MOVQ table+16(FP), SI
    MOVL 136(DI), AX
    ANDL $0x8d5, AX
    ROLW $8, AX
    SHRB $3, AL
    XORQ R12, R12
    XORQ R13, R13
    LEAQ miss<>(SB), R15
    MOVQ R15, 0(SP)
    LEAQ chain<>(SB), R15
    CALL DX
    TESTQ CX, CX
    JE done
    ADDQ CX, R12
    INCQ R13
done:
    MOVQ R13, tlb_blocks(SI)
    MOVQ DX, 128(DI)
    MOVQ R12, ret+24(FP)
    SHLB $3, AL
    ROLW $8, AX
    ANDL $0x8d5, AX
    ANDQ $-2262, 136(DI)
    ORQ AX, 136(DI)
    RET

TEXT miss<>(SB), NOSPLIT|NOFRAME, $0
    MOVQ R8, tlb_addr(SI)
    MOVQ CX, BX
    SHRL $16, BX
    MOVQ BX, tlb_write(SI)
    MOVL CX, BX
    SHRL $8, BX
    MOVBLZX BL, BX
    MOVQ BX, tlb_size(SI)
    MOVBQZX CL, CX
    RET

// Generated blocks tail-jump here. Only a miss or exhausted chain
// returns to enter, so the host stack depth is constant.
TEXT chain<>(SB), NOSPLIT|NOFRAME, $0
    ADDQ CX, R12
    INCQ R13
    CMPQ R12, tlb_budget(SI)
    JAE done
    MOVQ DX, R8
    SHRQ $15, R8
    XORQ DX, R8
    ANDQ $32767, R8
    SHLQ $2, R8
    MOVQ tlb_fast(SI), R9
    TESTQ R9, R9
    JE done
    LEAQ (R9)(R8*8), R9
    CMPQ (R9), DX
    JNE done
    MOVQ tlb_identity(SI), R10
    CMPQ fastEntry_identity(R9), R10
    JNE done
    MOVQ fastEntry_entry(R9), R11
    TESTQ R11, R11
    JE done
    MOVQ fastEntry_count(R9), R10
    ADDQ R12, R10
    CMPQ R10, tlb_budget(SI)
    JA done
    JMP R11
done:
    XORL CX, CX
    RET
