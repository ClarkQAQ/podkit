package linux

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

var procNetFiles = []string{"dev", "route", "tcp", "tcp6", "udp", "udp6", "unix"}

func (t *task) procNetwork(name string) []byte {
	if name == "dev" {
		return t.procNetDev()
	}
	if name == "route" {
		return t.procRoutes()
	}
	protocol, family := int(udp.ProtocolNumber), afInet
	if strings.HasPrefix(name, "tcp") {
		protocol = int(tcp.ProtocolNumber)
	}
	if strings.HasSuffix(name, "6") {
		family = afInet6
	}
	data := []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	if name == "unix" {
		data = []byte("Num       RefCount Protocol Flags    Type St Inode Path\n")
		family, protocol = afUnix, 0
	}
	slot := 0
	for _, f := range t.socketFiles(family, protocol) {
		s := f.sock
		if family == afUnix {
			flags, state := 0, 1
			if s.listening {
				flags = 1 << 16
			} else if s.peer != nil || s.rx != nil {
				state = 3
			}
			addr := strings.ReplaceAll(unixPath(s.local), "\x00", "@")
			data = fmt.Appendf(data, "0000000000000000: %08X 00000000 %08X %04X %02X %d %s\n", f.refs, flags, s.kind, state, s.inode, addr)
			continue
		}
		local, peer, state, tx, rx := s.inetInfo()
		if local.Port == 0 {
			continue
		}
		data = fmt.Appendf(data, "%4d: %s:%04X %s:%04X %02X %08X:%08X 00:00000000 00000000 %d 0 %d\n",
			slot, procIP(local, family), local.Port, procIP(peer, family), peer.Port, uint8(state), tx, rx, s.uid, s.inode)
		slot++
	}
	return data
}

func (t *task) socketFiles(family, protocol int) []*file {
	sockets := map[uint64]*file{}
	for _, p := range t.tasks {
		for _, f := range p.fds {
			if s := f.sock; s != nil && s.family == family && s.protocol == protocol {
				sockets[s.inode] = f
			}
		}
	}

	files := make([]*file, 0, len(sockets))
	for _, id := range slices.Sorted(maps.Keys(sockets)) {
		files = append(files, sockets[id])
	}
	return files
}

func (s *socket) inetInfo() (local, peer tcpip.FullAddress, state tcp.EndpointState, tx, rx int) {
	local, _ = s.ep.GetLocalAddress()
	if local.Port == 0 {
		return
	}
	peer, _ = s.ep.GetRemoteAddress()
	state = tcp.StateEstablished
	if s.kind == sockStream {
		state = tcp.EndpointState(s.ep.State())
		if state == tcp.StateConnecting {
			state = tcp.StateSynSent
		}
		// A bound TCP socket that has not called listen must not appear as
		// an unconnected listener when ss falls back to /proc/net/tcp.
		if state == tcp.StateClose || state > tcp.StateClosing {
			local.Port = 0
			return
		}
	} else if peer.Port == 0 {
		state = tcp.StateClose
	}
	if size, err := s.ep.GetSockOptInt(tcpip.SendQueueSizeOption); err == nil {
		tx = size
	}
	if size, err := s.ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err == nil {
		rx = size
	}
	return
}

func inetIP(a tcpip.FullAddress, family int) [16]byte {
	var b [16]byte
	raw := a.Addr.AsSlice()
	if family == afInet {
		if len(raw) >= 4 {
			copy(b[:], raw[len(raw)-4:])
		}
		return b
	}
	if len(raw) == 4 {
		b[10], b[11] = 0xff, 0xff
		copy(b[12:], raw)
	} else {
		copy(b[:], raw)
	}
	return b
}

// procfs displays each 32-bit address word in native byte order.
func procIP(a tcpip.FullAddress, family int) string {
	b := inetIP(a, family)
	if family == afInet {
		return fmt.Sprintf("%08X", le.Uint32(b[:]))
	}
	return fmt.Sprintf("%08X%08X%08X%08X", le.Uint32(b[:]), le.Uint32(b[4:]), le.Uint32(b[8:]), le.Uint32(b[12:]))
}

func (t *task) procNetDev() []byte {
	data := []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
	g, err := t.internet()
	if err != nil {
		return data
	}
	nics := g.NICInfo()
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		n := nics[id]
		s := n.Stats
		data = fmt.Appendf(data, "%6s: %d %d %d %d 0 0 0 0 %d %d 0 %d 0 0 0 0\n", n.Name,
			s.Rx.Bytes.Value(), s.Rx.Packets.Value(), s.MalformedL4RcvdPackets.Value(), s.DisabledRx.Packets.Value(),
			s.Tx.Bytes.Value(), s.Tx.Packets.Value(), s.TxPacketsDroppedNoBufferSpace.Value())
	}
	return data
}

type diskUsage struct {
	Reads, Writes, Flushes, ReadBytes, WrittenBytes uint64
	ReadTime, WriteTime, FlushTime                  time.Duration
}

func (k *Kernel) diskCounter(i int) *diskUsage {
	if len(k.diskUsage) != len(k.Disks) {
		k.diskUsage = make([]diskUsage, len(k.Disks))
	}
	return &k.diskUsage[i]
}

func (k *Kernel) diskIO(f *file, b []byte, off int64, write bool) (int, error) {
	s := k.diskCounter(int(f.name[7] - 'a'))
	start := time.Now()
	if write {
		n, err := f.disk.WriteAt(b, off)
		s.WriteTime += time.Since(start)
		s.Writes++
		s.WrittenBytes += uint64(n)
		return n, err
	}
	n, err := f.disk.ReadAt(b, off)
	s.ReadTime += time.Since(start)
	s.Reads++
	s.ReadBytes += uint64(n)
	return n, err
}

func (k *Kernel) syncDisk(f *file) error {
	s := k.diskCounter(int(f.name[7] - 'a'))
	start := time.Now()
	err := f.disk.Sync()
	s.FlushTime += time.Since(start)
	s.Flushes++
	return err
}

func (k *Kernel) diskStats(partitions bool) []byte {
	data := []byte{}
	if partitions {
		data = append(data, "major minor  #blocks  name\n\n"...)
	}
	for i, d := range k.Disks {
		if partitions {
			data = fmt.Appendf(data, " 252 %8d %10d vd%c\n", i*16, d.Size()/1024, 'a'+i)
			continue
		}
		s := k.diskCounter(i)
		ms := (s.ReadTime + s.WriteTime + s.FlushTime).Milliseconds()
		data = fmt.Appendf(data, " 252 %d vd%c %d 0 %d %d %d 0 %d %d 0 %d %d 0 0 0 0 %d %d\n",
			i*16, 'a'+i, s.Reads, s.ReadBytes/512, s.ReadTime.Milliseconds(), s.Writes, s.WrittenBytes/512, s.WriteTime.Milliseconds(), ms, ms, s.Flushes, s.FlushTime.Milliseconds())
	}
	return data
}
