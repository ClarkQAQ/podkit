#include "textflag.h"

TEXT ·invalidSignalFrame(SB),NOSPLIT|NOFRAME,$0-8
 MOVQ sp+0(FP), SP
 MOVQ $15, AX
 SYSCALL
 UD2

// Both branches initially share the Go stack. Only the parent may write it.
TEXT ·vforkExit(SB),NOSPLIT|NOFRAME,$0-8
 MOVQ $58, AX
 SYSCALL
 TESTQ AX, AX
 JNE parent
 MOVQ $60, AX
 MOVQ $71, DI
 SYSCALL
 UD2
parent:
 MOVQ AX, ret+0(FP)
 RET
