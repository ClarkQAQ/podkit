package linux

import (
	"math"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const acctOpenFlags = 1 | 1024 // O_WRONLY | O_APPEND

func (t *task) acct(ptr uint64) int64 {
	if !t.hasCapability(capSysPacct) {
		return -1
	}
	var next *vfs.Node
	if ptr != 0 {
		name, ok := t.String(ptr)
		if !ok {
			return -14
		}
		path, e := t.resolveName(atCWD, name, true, 0)
		if e != 0 {
			return e
		}
		if _, err := t.landlockOpen(path, acctOpenFlags); err != 0 {
			return err
		}
		var err error
		next, err = t.fs().Open(path, acctOpenFlags, 0)
		if err != nil {
			return errno(err)
		}
		if next.Stat().Mode&vfs.TypeMask != vfs.Regular {
			next.Close()
			return -13
		}
	}
	if t.accounting != nil {
		t.accounting.Close()
	}
	t.accounting = next
	return 0
}

// Linux comp_t has a 13-bit mantissa and a 3-bit base-8 exponent.
func acctCompact(value uint64) uint16 {
	var exponent, round uint64
	for value >= 1<<13 {
		round = value >> 2 & 1
		value >>= 3
		exponent++
	}
	value += round
	if value >= 1<<13 {
		value >>= 3
		exponent++
	}
	return uint16(min(exponent<<13|value, math.MaxUint16))
}

func (t *task) writeAccounting() {
	var record [64]byte // struct acct_v3
	if t.Signal != 0 {
		record[0] = 0x10 // AXSIG
	}
	record[1] = 3
	if term := t.Terminal; term != nil && term.ID < 0 {
		le.PutUint16(record[2:], uint16(136<<8|(-term.ID-1)))
	}
	info, status := t.childStatus()
	le.PutUint32(record[4:], status)
	le.PutUint32(record[8:], t.UID)
	le.PutUint32(record[12:], t.GID)
	le.PutUint32(record[16:], uint32(t.ID))
	le.PutUint32(record[20:], uint32(t.Parent))
	elapsed := max(time.Since(t.started)-time.Duration(t.StartedTicks)*clockTick, 0)
	le.PutUint32(record[24:], uint32((t.realtime()-int64(elapsed))/1e9))
	le.PutUint32(record[28:], math.Float32bits(float32(elapsed.Seconds())))
	le.PutUint16(record[32:], acctCompact(info.Utime))
	le.PutUint16(record[36:], acctCompact(t.MaxRSS))
	copy(record[48:], t.Comm[:])
	t.accounting.WriteAt(record[:], 0)
}
