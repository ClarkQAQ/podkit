package linux

import (
	"slices"
	"strings"
)

type queuedMessage struct {
	Priority uint32
	Data     []byte
}

type messageQueue struct {
	ID, Open    int
	Name        string
	Max, Size   uint64
	Messages    []queuedMessage
	PID, Signal int
	Value       uint64
	notify      *socket
	cookie      [32]byte
}

func (q *messageQueue) ready(events uint16) uint16 {
	var ready uint16
	if len(q.Messages) > 0 {
		ready |= 1
	}
	if uint64(len(q.Messages)) < q.Max {
		ready |= 4
	}
	return events & ready
}

func (t *task) mqName(ptr, flags, attr uint64, unlink bool) int64 {
	name, ok := t.String(ptr)
	if !ok {
		return -14
	}
	if name == "" {
		return -2
	}
	if strings.Contains(name, "/") {
		return -13
	}
	if len(name) > 255 {
		return -36
	}
	var q *messageQueue
	for _, candidate := range t.queues {
		if candidate.Name == name {
			q = candidate
			break
		}
	}
	if unlink {
		if q == nil {
			return -2
		}
		q.Name = ""
		if q.Open == 0 {
			delete(t.queues, q.ID)
		}
		return 0
	}
	if flags&3 == 3 {
		return -22
	}
	if t.freeFD(0) < 0 {
		return -24
	}
	if q != nil {
		if flags&0xc0 == 0xc0 {
			return -17
		}
	} else {
		if flags&64 == 0 {
			return -2
		}
		q = &messageQueue{Name: name, Max: 10, Size: 8192}
		if attr != 0 {
			var b [64]byte
			if !t.Read(attr, b[:]) {
				return -14
			}
			q.Max, q.Size = le.Uint64(b[8:]), le.Uint64(b[16:])
			if q.Max == 0 || q.Size == 0 || q.Max > 65536 || q.Size > 16<<20 {
				return -22
			}
		}
		if t.queues == nil {
			t.queues = map[int]*messageQueue{}
		}
		t.queueID++
		q.ID = t.queueID
		t.queues[q.ID] = q
	}
	q.Open++
	return t.addfd(&file{name: "/dev/mqueue/" + name, flags: int(flags) & (3 | nonblock), mq: q}, 0, true)
}

func (q *messageQueue) finishNotify(code byte) {
	if s := q.notify; s != nil && !s.closed {
		cookie := q.cookie
		cookie[len(cookie)-1] = code
		s.messages = append(s.messages, message{data: cookie[:], from: netlinkAddr(0)})
	}
	q.notify, q.PID = nil, 0
}

func (t *task) mqNotify(f *file, ptr uint64) int64 {
	if ptr == 0 {
		if f == nil || f.mq == nil {
			return -9
		}
		if f.mq.PID == t.Group {
			f.mq.finishNotify(2)
		}
		return 0
	}
	var data [64]byte
	if !t.Read(ptr, data[:]) {
		return -14
	}
	var notify *socket
	var cookie [32]byte
	sig := int(le.Uint32(data[8:]))
	switch le.Uint32(data[12:]) {
	case 0:
		if sig == 0 || sig > 64 {
			return -22
		}
	case 1:
		sig = 0
	case 2: // SIGEV_THREAD uses a netlink socket and a 32-byte cookie.
		if !t.Read(le.Uint64(data[:]), cookie[:]) {
			return -14
		}
		target := t.fds[sig]
		if target == nil {
			return -9
		}
		if target.sock == nil {
			return -88
		}
		if target.sock.family != afNetlink {
			return -22
		}
		notify, sig = target.sock, 0
	default:
		return -22
	}
	if f == nil || f.mq == nil {
		return -9
	}
	q := f.mq
	if q.PID != 0 {
		return -16
	}
	q.notify, q.cookie = notify, cookie
	q.PID, q.Signal, q.Value = t.Group, sig, le.Uint64(data[:])
	return 0
}

func (t *task) mqueue(num uint64, args [6]uint64) int64 {
	fd, ptr, size, prio, timeout := args[0], args[1], args[2], args[3], args[4]
	if num == 180 || num == 181 {
		return t.mqName(fd, ptr, prio, num == 181)
	}
	f := t.fds[int(int32(fd))]
	if num == 184 {
		return t.mqNotify(f, ptr)
	}
	if num == 185 {
		var flags uint64
		if ptr != 0 {
			var data [64]byte
			if !t.Read(ptr, data[:]) {
				return -14
			}
			flags = le.Uint64(data[:])
			if flags&^nonblock != 0 {
				return -22
			}
		}
		if f == nil || f.mq == nil {
			return -9
		}
		old := f.flags & nonblock
		if ptr != 0 {
			f.flags = f.flags&^nonblock | int(flags)
		}
		if size == 0 {
			return 0
		}
		q := f.mq
		return t.words(size, uint64(old), q.Max, q.Size, uint64(len(q.Messages)), 0, 0, 0, 0)
	}
	expired := false
	if timeout != 0 {
		end, err := t.readTimespec(timeout)
		if err != 0 {
			return err
		}
		expired = int64(end) <= t.realtime()
	}
	send := num == 182
	if send && uint32(prio) >= 32768 {
		return -22
	}
	if f == nil || f.mq == nil || send && f.flags&3 == 0 || !send && f.flags&3 == 1 {
		return -9
	}
	q := f.mq
	if send && size > q.Size || !send && size < q.Size {
		return -90
	}
	var msg queuedMessage
	if send {
		msg = queuedMessage{Priority: uint32(prio), Data: make([]byte, size)}
		if !t.Read(ptr, msg.Data) {
			return -14
		}
	}
	if send && uint64(len(q.Messages)) == q.Max || !send && len(q.Messages) == 0 {
		if f.flags&nonblock != 0 {
			return -11
		}
		if expired {
			return -110
		}
		return t.block()
	}
	defer func() {
		// Separate opens have independent epoll registrations on the same queue.
		for _, task := range t.tasks {
			for _, other := range task.fds {
				if other.mq == q {
					t.updateEdges(other)
				}
			}
		}
	}()
	if send {
		index := len(q.Messages)
		for index > 0 && q.Messages[index-1].Priority < msg.Priority {
			index--
		}
		q.Messages = slices.Insert(q.Messages, index, msg)
		if len(q.Messages) == 1 && q.PID != 0 {
			if p := t.tasks[q.PID]; p != nil && q.Signal != 0 {
				p.signalTarget(q.Signal).queueSignal(q.Signal, signalInfo{Code: -3, PID: uint32(t.Group), UID: t.UID, Value: q.Value})
			}
			q.finishNotify(1)
		}
		return 0
	}
	msg = q.Messages[0]
	q.Messages[0] = queuedMessage{}
	q.Messages = q.Messages[1:]
	if prio != 0 && !t.Put32(prio, msg.Priority) || !t.Write(ptr, msg.Data) {
		return -14
	}
	return int64(len(msg.Data))
}
