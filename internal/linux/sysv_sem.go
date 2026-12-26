package linux

import "time"

func (t *task) semOwner() int {
	if t.SemGroup != 0 {
		return t.SemGroup
	}
	return t.ID
}

func (t *task) undoSemaphores() {
	if len(t.ipc.Objects) == 0 {
		return
	}
	if t.SemGroup != 0 {
		for _, other := range t.tasks {
			if !other.Exited && other.SemGroup == t.SemGroup {
				return
			}
		}
	}
	for _, obj := range t.ipc.Objects {
		undo := obj.Undo[t.semOwner()]
		if len(undo) == 0 {
			continue
		}
		for i, delta := range undo {
			obj.Sems[i] = uint16(min(semMax, max(0, int(obj.Sems[i])+delta)))
			obj.LastPID[i] = t.Group
		}
		delete(obj.Undo, t.semOwner())
		obj.Sent = t.ipcTime()
	}
}

func (t *task) semCtl(id int, obj *ipcObject, n, cmd int, arg uint64) int64 {
	if cmd != 13 && cmd != 17 && (n < 0 || n >= len(obj.Sems)) {
		return -22
	}
	switch cmd {
	case 11:
		return int64(obj.LastPID[n])
	case 12:
		return int64(obj.Sems[n])
	case 14, 15:
		var count int64
		for _, p := range t.tasks {
			if !p.Exited && p.IPCWait == id && int(p.SemWait) == n && p.SemWaitZero == (cmd == 15) {
				count++
			}
		}
		return count
	case 16:
		if uint32(arg) > semMax {
			return -34
		}
		obj.Sems[n] = uint16(arg)
		obj.LastPID[n] = t.Group
		for _, undo := range obj.Undo {
			delete(undo, uint16(n))
		}
	case 13, 17:
		buf := make([]byte, 2*len(obj.Sems))
		if cmd == 13 {
			for i, v := range obj.Sems {
				le.PutUint16(buf[2*i:], v)
			}
			return t.copyout(arg, buf)
		}
		if !t.Read(arg, buf) {
			return -14
		}
		for i := range obj.Sems {
			if le.Uint16(buf[2*i:]) > semMax {
				return -34
			}
		}
		for i := range obj.Sems {
			obj.Sems[i] = le.Uint16(buf[2*i:])
			obj.LastPID[i] = t.Group
		}
		obj.Undo = nil
	}
	obj.Created = t.ipcTime()
	return 0
}

func (t *task) semOp(id int, obj *ipcObject, ptr, n, timeout uint64) int64 {
	if n == 0 {
		return -22
	}
	if n > semOps {
		return -7
	}
	var delay time.Duration
	if timeout != 0 {
		var ts [16]byte
		if !t.Read(timeout, ts[:]) {
			return -14
		}
		var ok bool
		delay, ok = timerDuration(ts[:], time.Nanosecond)
		if !ok {
			return -22
		}
	}
	ops := make([]byte, 6*n)
	if !t.Read(ptr, ops) {
		return -14
	}
	for i := 0; i < len(ops); i += 6 {
		if int(le.Uint16(ops[i:])) >= len(obj.Sems) {
			return -27
		}
	}
	// Stage all six-byte sembuf operations before committing any of them.
	values := make(map[uint16]int)
	adjust := make(map[uint16]int)
	owner := t.semOwner()
	for i := 0; i < len(ops); i += 6 {
		index := le.Uint16(ops[i:])
		op := int(int16(le.Uint16(ops[i+2:])))
		flags := le.Uint16(ops[i+4:])
		value, ok := values[index]
		if !ok {
			value = int(obj.Sems[index])
		}
		if value+op < 0 || op == 0 && value != 0 {
			if flags&ipcNowait != 0 || timeout != 0 && t.timeout(delay) {
				return -11
			}
			t.SemWait, t.SemWaitZero = index, op == 0
			return t.waitIPC(id)
		}
		if value+op > semMax {
			return -34
		}
		values[index] = value + op
		if flags&010000 != 0 && op != 0 {
			adjust[index] -= op
			delta := obj.Undo[owner][index] + adjust[index]
			if delta < -semMax-1 || delta > semMax {
				return -34
			}
		}
	}
	for i, v := range values {
		obj.Sems[i] = uint16(v)
		obj.LastPID[i] = t.Group
	}
	if len(adjust) != 0 {
		if obj.Undo == nil {
			obj.Undo = make(map[int]map[uint16]int)
		}
		if obj.Undo[owner] == nil {
			obj.Undo[owner] = make(map[uint16]int)
		}
		for i, v := range adjust {
			obj.Undo[owner][i] += v
			if obj.Undo[owner][i] == 0 {
				delete(obj.Undo[owner], i)
			}
		}
	}
	obj.Sent = t.ipcTime()
	return 0
}
