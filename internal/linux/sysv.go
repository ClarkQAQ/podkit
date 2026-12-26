package linux

import (
	"math"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

const (
	ipcMSG       = 186
	ipcSEM       = 190
	ipcSHM       = 194
	ipcCreate    = 01000
	ipcExclusive = 02000
	ipcNowait    = 04000
	msgMax       = 8192
	msgBytes     = 16384
	semMax       = 32767
	semOps       = 500
	semCount     = 32000
)

type sysvIPC struct {
	Next     int
	Objects  map[int]*ipcObject
	attached map[*memory.Space]map[uint64]int
}

type ipcObject struct {
	Kind                       uint64
	Key                        int32
	UID, GID, CUID, CGID, Mode uint32
	Created, Sent, Received    uint64
	Creator, Sender, Receiver  int
	Size, Bytes                uint64
	Messages                   []ipcMessage
	Sems                       []uint16
	LastPID                    []int
	Undo                       map[int]map[uint16]int
	pages                      []*[memory.PageSize]byte
}

type ipcMessage struct {
	Type int64
	Data []byte
}

func (t *task) ipcTime() uint64 { return uint64(t.realtime() / int64(time.Second)) }

func (t *task) sysvIPC(num uint64, args [6]uint64) int64 {
	a, b, c, d, e := args[0], args[1], args[2], args[3], args[4]
	if num == 197 {
		id := t.ipc.attached[t.Space][a]
		if id == 0 {
			return -22
		}
		if t.sealed(a, t.ipc.Objects[id].Size) {
			return -1
		}
		t.detachSegment(t.Space, a)
		return 0
	}
	kind := num - (num-ipcMSG)%4
	if num == kind {
		if kind == ipcMSG {
			c, b = b, 0
		}
		return t.getIPC(kind, int32(a), b, c)
	}
	id := int(int32(a))
	obj := t.ipc.Objects[id]
	waiting := t.IPCWait
	t.IPCWait = 0
	if num == kind+1 {
		if kind == ipcSEM {
			b, c = c, d
		}
		cmd := int(int32(b))
		if cmd == 3 || kind == ipcMSG && cmd == 12 || kind == ipcSEM && cmd == 19 || kind == ipcSHM && cmd == 14 {
			return t.ipcInfo(kind, cmd, c)
		}
		if obj == nil || obj.Kind != kind {
			return -22
		}
		return t.controlIPC(id, obj, cmd, c, int(int32(args[1])))
	}
	if obj == nil || obj.Kind != kind {
		if waiting != 0 && waiting == id {
			t.Until = time.Time{}
			return -43
		}
		return -22
	}
	switch num {
	case 188:
		return t.receiveMsg(id, obj, b, c, int64(d), e)
	case 189:
		return t.sendMsg(id, obj, b, c, d)
	case 192, 193:
		if num == 193 {
			d = 0
		}
		ret := t.semOp(id, obj, b, c, d)
		if t.IPCWait == 0 {
			t.Until = time.Time{}
		}
		return ret
	case 196:
		return t.attachSegment(id, obj, b, c)
	}
	return -22
}

func (t *task) getIPC(kind uint64, key int32, size, flags uint64) int64 {
	if key != 0 {
		for id, obj := range t.ipc.Objects {
			if obj.Kind == kind && obj.Key == key {
				if flags&(ipcCreate|ipcExclusive) == ipcCreate|ipcExclusive {
					return -17
				}
				if size > obj.Size {
					return -22
				}
				return int64(id)
			}
		}
		if flags&ipcCreate == 0 {
			return -2
		}
	}
	obj := &ipcObject{Kind: kind, Key: key, UID: t.UID, GID: t.GID, CUID: t.UID, CGID: t.GID, Mode: uint32(flags) & 0777, Created: t.ipcTime(), Creator: t.Group, Size: size}
	switch kind {
	case ipcMSG:
		obj.Size = msgBytes
	case ipcSEM:
		if size == 0 || size > semCount {
			return -22
		}
		obj.Sems = make([]uint16, size)
		obj.LastPID = make([]int, size)
	case ipcSHM:
		if size == 0 || size > t.MaxPages*memory.PageSize {
			return -22
		}
	}
	if t.ipc.Objects == nil {
		t.ipc.Objects = make(map[int]*ipcObject)
	}
	t.ipc.Next++
	t.ipc.Objects[t.ipc.Next] = obj
	return int64(t.ipc.Next)
}

func (t *task) controlIPC(id int, obj *ipcObject, cmd int, ptr uint64, num int) int64 {
	if obj.Kind == ipcSEM && cmd >= 11 && cmd <= 17 {
		return t.semCtl(id, obj, num, cmd, ptr)
	}
	if obj.Kind == ipcSHM && (cmd == 11 || cmd == 12) {
		obj.Mode &^= 02000
		if cmd == 11 {
			obj.Mode |= 02000
		}
		return 0
	}
	size := map[uint64]int{ipcMSG: 120, ipcSEM: 88, ipcSHM: 112}[obj.Kind]
	if obj.Kind == ipcSEM && t.isX86() {
		size = 104
	}
	var b [120]byte
	switch cmd {
	case 0: // IPC_RMID
		if obj.Kind == ipcSHM && t.ipc.attaches(id) > 0 {
			obj.Key = 0
			obj.Mode |= 01000
		} else {
			delete(t.ipc.Objects, id)
		}
		return 0
	case 1:
		if !t.Read(ptr, b[:size]) {
			return -14
		}
		obj.UID, obj.GID = le.Uint32(b[4:]), le.Uint32(b[8:])
		obj.Mode = obj.Mode&^0777 | le.Uint32(b[20:])&0777
		if obj.Kind == ipcMSG {
			obj.Size = le.Uint64(b[88:])
		}
		obj.Created = t.ipcTime()
		return 0
	}
	stat := map[uint64]int{ipcMSG: 11, ipcSEM: 18, ipcSHM: 13}[obj.Kind]
	if cmd != 2 && cmd != stat && cmd != stat+2 {
		return -22
	}
	for i, v := range []uint32{uint32(obj.Key), obj.UID, obj.GID, obj.CUID, obj.CGID, obj.Mode} {
		le.PutUint32(b[4*i:], v)
	}
	switch obj.Kind {
	case ipcMSG:
		for i, v := range []uint64{obj.Sent, obj.Received, obj.Created, obj.Bytes, uint64(len(obj.Messages)), obj.Size} {
			le.PutUint64(b[48+8*i:], v)
		}
		le.PutUint32(b[96:], uint32(obj.Sender))
		le.PutUint32(b[100:], uint32(obj.Receiver))
	case ipcSEM:
		le.PutUint64(b[48:], obj.Sent)
		// x86_64 semid64_ds pads both timestamps with an extra word.
		if t.isX86() {
			le.PutUint64(b[64:], obj.Created)
			le.PutUint64(b[80:], obj.Size)
		} else {
			le.PutUint64(b[56:], obj.Created)
			le.PutUint64(b[64:], obj.Size)
		}
	case ipcSHM:
		for i, v := range []uint64{obj.Size, obj.Sent, obj.Received, obj.Created} {
			le.PutUint64(b[48+8*i:], v)
		}
		le.PutUint32(b[80:], uint32(obj.Creator))
		le.PutUint32(b[84:], uint32(obj.Sender))
		le.PutUint64(b[88:], uint64(t.ipc.attaches(id)))
	}
	if !t.Write(ptr, b[:size]) {
		return -14
	}
	if cmd != 2 {
		return int64(id)
	}
	return 0
}

func (t *task) ipcInfo(kind uint64, cmd int, ptr uint64) int64 {
	var highest int
	var count, total, used uint64
	for id, obj := range t.ipc.Objects {
		if obj.Kind != kind {
			continue
		}
		count++
		highest = max(id, highest)
		switch kind {
		case ipcMSG:
			total += uint64(len(obj.Messages))
			used += obj.Bytes
		case ipcSEM:
			total += obj.Size
		case ipcSHM:
			total += memory.Up(obj.Size) / memory.PageSize
			used += uint64(len(obj.pages))
		}
	}
	var err int64
	if kind == ipcSHM {
		if cmd == 3 {
			err = t.words(ptr, t.MaxPages*memory.PageSize, 1, 4096, 4096, t.MaxPages, 0, 0, 0, 0)
		} else {
			err = t.words(ptr, count, total, used, 0, 0, 0)
		}
	} else {
		fields := []uint32{0, 0, msgMax, msgBytes, 32000, 0, 0, 0}
		if kind == ipcSEM {
			fields = []uint32{0, 1024000000, semCount, 0, semCount, semOps, semCount, 0, semMax, semMax}
			if cmd != 3 {
				fields[7], fields[9] = uint32(count), uint32(total)
			}
		} else if cmd != 3 {
			fields[0], fields[1], fields[6] = uint32(count), uint32(total), uint32(used)
		}
		for i, v := range fields {
			if !t.Put32(ptr+uint64(i)*4, v) {
				return -14
			}
		}
	}
	if err != 0 {
		return err
	}
	return int64(highest)
}

func (t *task) waitIPC(id int) int64 {
	t.IPCWait = id
	return t.block()
}

func (t *task) sendMsg(id int, q *ipcObject, ptr, size, flags uint64) int64 {
	if size > msgMax {
		return -22
	}
	var buf [8]byte
	if !t.Read(ptr, buf[:]) {
		return -14
	}
	typ := int64(le.Uint64(buf[:]))
	if typ <= 0 {
		return -22
	}
	if q.Bytes+size > q.Size || uint64(len(q.Messages)) >= q.Size {
		if flags&ipcNowait != 0 {
			return -11
		}
		return t.waitIPC(id)
	}
	data := make([]byte, size)
	if !t.Read(ptr+8, data) {
		return -14
	}
	q.Messages = append(q.Messages, ipcMessage{typ, data})
	q.Bytes += size
	q.Sent, q.Sender = t.ipcTime(), t.Group
	return 0
}

func (t *task) receiveMsg(id int, q *ipcObject, ptr, size uint64, typ int64, flags uint64) int64 {
	const noError, except, copyMsg = 010000, 020000, 040000
	peek := flags&copyMsg != 0
	if int64(size) < 0 || peek && flags&(ipcNowait|except) != ipcNowait {
		return -22
	}
	index := -1
	for i, m := range q.Messages {
		switch {
		case peek:
			if int64(i) == typ {
				index = i
			}
		case typ < 0:
			if (typ == math.MinInt64 || m.Type <= -typ) && (index < 0 || m.Type < q.Messages[index].Type) {
				index = i
			}
			continue
		case typ == 0 || (m.Type == typ) == (flags&except == 0):
			index = i
		}
		if index >= 0 {
			break
		}
	}
	if index < 0 {
		if flags&ipcNowait != 0 {
			return -42
		}
		return t.waitIPC(id)
	}
	m := q.Messages[index]
	if uint64(len(m.Data)) > size && flags&noError == 0 {
		return -7
	}
	n := min(size, uint64(len(m.Data)))
	if !peek {
		q.Messages = slices.Delete(q.Messages, index, index+1)
		q.Bytes -= uint64(len(m.Data))
		q.Received, q.Receiver = t.ipcTime(), t.Group
	}
	if !t.Put64(ptr, uint64(m.Type)) || !t.Write(ptr+8, m.Data[:n]) {
		return -14
	}
	return int64(n)
}
