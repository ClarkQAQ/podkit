#include "textflag.h"

TEXT initSHA<>(SB),NOSPLIT,$0-0
 JMP libSHAInit(SB)
GLOBL ·initSHA(SB),RODATA,$8
DATA ·initSHA(SB)/8,$initSHA<>(SB)

TEXT updateSHA<>(SB),NOSPLIT,$0-0
 JMP libSHAUpdate(SB)
GLOBL ·updateSHA(SB),RODATA,$8
DATA ·updateSHA(SB)/8,$updateSHA<>(SB)

TEXT finalSHA<>(SB),NOSPLIT,$0-0
 JMP libSHAFinal(SB)
GLOBL ·finalSHA(SB),RODATA,$8
DATA ·finalSHA(SB)/8,$finalSHA<>(SB)
