package linux

import (
	"bytes"
	"fmt"
	"time"
)

const logCapacity = 1 << 16

// READ consumes its own cursor. CLEAR only affects READ_ALL and READ_CLEAR.
type guestLog struct {
	Data          []byte
	Read, Cleared int
	Level, Saved  int32
}

func (k *Kernel) initLog() {
	k.log.Level = 7
	k.logMessage(6, "PodKit Linux guest: %d CPUs, %d MiB memory", k.CPUs, k.MemoryMiB)
	for i, d := range k.Disks {
		k.logMessage(6, "vd%c: %d 512-byte sectors", 'a'+i, d.Size()/512)
	}
	if k.netstack != nil {
		for _, n := range k.netstack.NICInfo() {
			k.logMessage(6, "%s: MTU %d", n.Name, n.MTU)
		}
	}
}

func (k *Kernel) logMessage(level int, format string, args ...any) {
	l := &k.log
	l.Data = fmt.Appendf(l.Data, "<%d>[%12.6f] ", level, time.Since(k.started).Seconds())
	l.Data = append(fmt.Appendf(l.Data, format, args...), '\n')
	if excess := len(l.Data) - logCapacity; excess > 0 {
		drop := excess + bytes.IndexByte(l.Data[excess:], '\n') + 1
		l.Data = l.Data[drop:]
		l.Read = max(l.Read-drop, 0)
		l.Cleared = max(l.Cleared-drop, 0)
	}
}

func (t *task) syslog(action int32, ptr uint64, n int32) int64 {
	if !t.hasCapability(capSyslog) {
		return -1
	}
	l := &t.log
	switch action {
	case 0, 1:
	case 2, 3, 4:
		if n < 0 {
			return -22
		}
		if n == 0 {
			return 0
		}
		var data []byte
		if action == 2 {
			if l.Read == len(l.Data) {
				return t.block()
			}
			data = l.Data[l.Read:min(l.Read+int(n), len(l.Data))]
		} else {
			data = l.Data[max(l.Cleared, len(l.Data)-int(n)):]
		}
		if len(data) > 0 && !t.Write(ptr, data) {
			return -14
		}
		if action == 2 {
			l.Read += len(data)
		} else if action == 4 {
			l.Cleared = len(l.Data)
		}
		return int64(len(data))
	case 5:
		l.Cleared = len(l.Data)
	case 6:
		if l.Saved == 0 {
			l.Saved = l.Level
		}
		l.Level = 1
	case 7:
		if l.Saved != 0 {
			l.Level, l.Saved = l.Saved, 0
		}
	case 8:
		if n < 1 || n > 8 {
			return -22
		}
		l.Level, l.Saved = n, 0
	case 9:
		return int64(len(l.Data) - l.Read)
	case 10:
		return logCapacity
	default:
		return -22
	}
	return 0
}
