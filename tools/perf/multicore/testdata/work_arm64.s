#include "textflag.h"

// iterations, thread count, checksum, completed
GLOBL work(SB), NOPTR, $32

TEXT _start(SB), NOSPLIT|NOFRAME, $0
	MOVD $work(SB), R12
	MOVD R12, R1
	MOVD $0, R0
	MOVD $16, R2
	MOVD $63, R8
	SVC // read
	CMP $16, R0
	BNE fail

	MOVD 8(R12), R13
	SUBS $1, R13
	BEQ compute
clone:
	MOVD $0x10f00, R0 // CLONE_THREAD|SIGHAND|FILES|FS|VM
	MOVD $0, R1
	MOVD $0, R2
	MOVD $0, R3
	MOVD $0, R4
	MOVD $220, R8
	SVC
	CMP $0, R0
	BLT fail
	BEQ compute
	SUBS $1, R13
	BNE clone

compute:
	MOVD (R12), R14
	ADD $1, R13, R9
loop:
	EOR R9<<13, R9
	EOR R9>>7, R9
	EOR R9<<17, R9
	SUBS $1, R14
	BNE loop

	ADD $16, R12, R10
sum:
	LDAXR (R10), R11
	ADD R9, R11
	STLXR R11, (R10), R15
	CBNZ R15, sum
	ADD $8, R10
done:
	LDAXR (R10), R11
	ADD $1, R11
	STLXR R11, (R10), R15
	CBNZ R15, done
	CBZ R13, join
	MOVD $93, R8
	MOVD $0, R0
	SVC // exit
join:
	LDAR (R10), R11
	MOVD 8(R12), R9
	CMP R9, R11
	BNE join
	MOVD $64, R8
	MOVD $1, R0
	ADD $16, R12, R1
	MOVD $8, R2
	SVC // write
	MOVD $0, R0
	B end
fail:
	MOVD $1, R0
end:
	MOVD $94, R8
	SVC // exit_group
