#include "textflag.h"

TEXT ·invalidSignalFrame(SB),NOSPLIT|NOFRAME,$0-8
 MOVD sp+0(FP), R0
 MOVD R0, RSP
 MOVD $139, R8
 SVC
 UNDEF
