#include "textflag.h"

TEXT initStream<>(SB),NOSPLIT,$0-0
 JMP libcompression_init(SB)
GLOBL ·initStream(SB),RODATA,$8
DATA ·initStream(SB)/8,$initStream<>(SB)

TEXT processStream<>(SB),NOSPLIT,$0-0
 JMP libcompression_process(SB)
GLOBL ·processStream(SB),RODATA,$8
DATA ·processStream(SB)/8,$processStream<>(SB)

TEXT destroyStream<>(SB),NOSPLIT,$0-0
 JMP libcompression_destroy(SB)
GLOBL ·destroyStream(SB),RODATA,$8
DATA ·destroyStream(SB)/8,$destroyStream<>(SB)
