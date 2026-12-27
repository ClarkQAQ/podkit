package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClarkQAQ/podkit/network"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type sockets struct {
	socketID   uint64
	netstack   *network.Guest
	publishing sync.WaitGroup
	unix       map[string]*socket
	netlink    map[netlinkPort]*socket
	vsock      map[uint32]*socket
	hosts      map[uint32]*vsListener
}

const (
	afUnix        = 1
	afInet        = 2
	afInet6       = 10
	afNetlink     = 16
	afVsock       = 40
	sockStream    = 1
	sockDgram     = 2
	sockRaw       = 3
	sockSeqPacket = 5
	nonblock      = 0x800
	asyncIO       = 0x2000
	cloexec       = 0x80000

	msgPeek        = 2
	msgCtrunc      = 8
	msgTrunc       = 32
	msgDontwait    = 64
	msgCmsgCloexec = 0x40000000
	scmRights      = 1
	scmCredentials = 2
)

type unixCredentials struct {
	pid, uid, gid uint32
}

type message struct {
	data        []byte
	from        []byte
	rights      []*file
	creds       unixCredentials
	hopLimit    uint8
	hasHopLimit bool
	truncated   bool
}

type socket struct {
	owner                                  int
	async                                  bool
	queue                                  *waiter.Queue
	notify                                 *waiter.Entry
	landlock                               landlockDomain
	inode                                  uint64
	family, kind, protocol                 int
	ep                                     tcpip.Endpoint
	listening, closed, shutRead, shutWrite bool
	backlog                                int
	local, remote                          []byte
	peer                                   *socket
	passCred                               bool
	pending                                []*socket
	messages                               []message
	release                                func()
	rx, tx                                 *stream
	pid                                    int
	uid, gid                               uint32
	options                                map[[2]uint64]int
	timeout                                [2]time.Duration
}

func (k *Kernel) initSockets() error {
	k.unix = make(map[string]*socket)
	k.netlink = make(map[netlinkPort]*socket)
	k.vsock = make(map[uint32]*socket)
	k.hosts = make(map[uint32]*vsListener)
	if k.Network != nil {
		var err error
		k.netstack, err = network.OpenGuest(k.ctx, k.Network)
		return err
	}
	return nil
}

func (k *Kernel) internet() (*network.Guest, error) {
	if k.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if k.netstack == nil {
		g, err := network.OpenGuest(k.ctx, nil)
		if err != nil {
			return nil, err
		}
		k.netstack = g
	}
	return k.netstack, nil
}

func (k *Kernel) closeSockets() {
	k.mu.Lock()
	for _, l := range k.hosts {
		l.shutdown()
	}
	g := k.netstack
	k.mu.Unlock()
	k.publishing.Wait()
	if g != nil {
		g.Close()
	}
}

func guestLoopback(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), Port: port}
}

func (k *Kernel) DialGuest(ctx context.Context, port uint16) (net.Conn, error) {
	k.mu.Lock()
	g, err := k.internet()
	k.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialContextTCP(ctx, g.Stack, guestLoopback(port), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (k *Kernel) HTTPTransport() *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errors.New("invalid guest HTTP port")
		}
		return k.DialGuest(ctx, uint16(n))
	}}
}

// netFile exposes the same logical address space as the guest sockets.
func (t *task) netFile(name string) []byte {
	if name == "/etc/hosts" {
		data, err := t.fs().ReadFile(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if len(data) == 0 {
			data = []byte("127.0.0.1\tlocalhost\n::1\tlocalhost\n")
		} else if data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		ip := "127.0.0.1"
		if t.netstack != nil && t.netstack.Gateway != nil {
			const eth0 = 2
			if addr, err := t.netstack.GetMainNICAddress(eth0, ipv4.ProtocolNumber); err == nil {
				ip = addr.Address.String()
			}
		}
		data = fmt.Appendf(data, "%s\t%s", ip, t.hostName())
		if short, _, ok := strings.Cut(t.hostName(), "."); ok {
			data = append(data, " "+short...)
		}
		return append(data, '\n')
	}
	if name == "/etc/resolv.conf" {
		if t.Network == nil {
			return nil
		}
		return []byte("nameserver 10.0.2.3\n")
	}
	return t.procNetwork(strings.TrimPrefix(name, "/proc/net/"))
}

func socketError(e tcpip.Error) int64 {
	switch e.(type) {
	case nil, *tcpip.ErrClosedForReceive:
		return 0
	case *tcpip.ErrWouldBlock:
		return -11
	case *tcpip.ErrClosedForSend:
		return -32
	case *tcpip.ErrBadBuffer, *tcpip.ErrBadAddress:
		return -14
	case *tcpip.ErrAddressFamilyNotSupported:
		return -97
	case *tcpip.ErrAlreadyConnected:
		return -106
	case *tcpip.ErrAlreadyConnecting:
		return -114
	case *tcpip.ErrBadLocalAddress:
		return -99
	case *tcpip.ErrConnectionRefused:
		return -111
	case *tcpip.ErrConnectStarted:
		return -115
	case *tcpip.ErrConnectionAborted, *tcpip.ErrAborted:
		return -103
	case *tcpip.ErrConnectionReset:
		return -104
	case *tcpip.ErrDestinationRequired:
		return -89
	case *tcpip.ErrMessageTooLong:
		return -90
	case *tcpip.ErrNetworkUnreachable, *tcpip.ErrNoNet:
		return -101
	case *tcpip.ErrHostUnreachable:
		return -113
	case *tcpip.ErrNotConnected:
		return -107
	case *tcpip.ErrPortInUse, *tcpip.ErrNoPortAvailable:
		return -98
	case *tcpip.ErrNotSupported:
		return -95
	case *tcpip.ErrTimeout:
		return -110
	case *tcpip.ErrNotPermitted, *tcpip.ErrBroadcastDisabled:
		return -13
	default:
		return -22
	}
}

func (t *task) newSocket(family, kind, proto int) (*socket, int64) {
	if kind & ^(15|cloexec|nonblock) != 0 {
		return nil, -22
	}
	s := &socket{family: family, kind: kind & 15, protocol: proto, pid: t.tgid(), uid: t.UID, gid: t.GID}
	s.landlock = t.Landlock
	switch family {
	case afInet, afInet6:
		var transport tcpip.TransportProtocolNumber
		switch {
		case family == afInet && proto == int(icmp.ProtocolNumber4) && (s.kind == sockRaw || s.kind == sockDgram):
			transport = icmp.ProtocolNumber4
		case family == afInet6 && proto == int(icmp.ProtocolNumber6) && (s.kind == sockRaw || s.kind == sockDgram):
			transport = icmp.ProtocolNumber6
		case s.kind == sockDgram:
			transport = udp.ProtocolNumber
		case s.kind == sockStream:
			transport = tcp.ProtocolNumber
		default:
			return nil, -94
		}
		if proto != 0 && proto != int(transport) {
			return nil, -93
		}
		s.protocol = int(transport)
		netProto := ipv4.ProtocolNumber
		if family == afInet6 {
			netProto = ipv6.ProtocolNumber
		}
		g, err := t.internet()
		if err != nil {
			return nil, -100
		}
		var e tcpip.Error
		s.queue = new(waiter.Queue)
		if s.kind == sockRaw {
			s.ep, e = g.NewRawEndpoint(transport, netProto, s.queue, true)
		} else {
			s.ep, e = g.NewEndpoint(transport, netProto, s.queue)
		}
		if e != nil {
			return nil, socketError(e)
		}
	case afNetlink:
		if s.kind != sockRaw && s.kind != sockDgram {
			return nil, -94
		}
		if proto != 0 && proto != netlinkSockDiag {
			return nil, -93
		}
	case afUnix:
		if proto != 0 && proto != afUnix {
			return nil, -93
		}
		s.protocol = 0
		if s.kind != sockStream && s.kind != sockDgram && s.kind != sockSeqPacket {
			return nil, -94
		}
	case afVsock:
		if s.kind != sockStream {
			return nil, -94
		}
	default:
		return nil, -97
	}
	return s, 0
}

func (t *task) sockFD(s *socket, flags int) int64 {
	t.socketID++
	s.inode = t.socketID
	fd := t.addfd(&file{name: fmt.Sprintf("socket:[%d]", s.inode), sock: s, flags: 2 | flags&nonblock}, 0, flags&cloexec != 0)
	if fd < 0 {
		s.close()
	}
	return fd
}

func (s *socket) close() {
	if s.closed {
		return
	}
	s.closed = true
	s.stopAsync()
	if s.ep != nil {
		s.ep.Close()
	}
	if s.release != nil {
		s.release()
	}
	if s.rx != nil {
		s.rx.Close()
	}
	if s.tx != nil {
		s.tx.Close()
	}
	for _, peer := range s.pending {
		peer.close()
	}
	for _, msg := range s.messages {
		releaseRights(msg.rights)
	}
	s.pending, s.messages = nil, nil
}

func releaseRights(rights []*file) {
	for _, f := range rights {
		f.refs--
		if f.refs == 0 {
			f.releaseResources()
			f.detachWatches()
			if f.perf != nil {
				f.perf.close()
			}
			if f.notify != nil {
				f.closeNotify()
			}
			if f.ring != nil {
				f.closeRing()
			}
			named := f.closeFIFO()
			if f.sock != nil {
				f.sock.close()
			}
			if f.node != nil {
				f.node.Close()
			}
			if f.dev != nil {
				f.dev.Close()
			}
			if !named && f.input != nil && f.input.pipe {
				f.input.Close()
			}
			if !named && f.output != nil {
				f.closeOutput()
			}
		}
	}
}

func socketEvents(events uint16) waiter.EventMask {
	mask := waiter.EventMask(events) | waiter.EventErr | waiter.EventHUp
	// TCP reports a peer FIN through the readable queue, including when
	// the caller only requested EPOLLRDHUP.
	if mask&waiter.EventRdHUp != 0 {
		mask |= waiter.ReadableEvents
	}
	return mask
}

func (s *socket) poll(events uint16) uint16 {
	if s.ep != nil {
		return uint16(s.ep.Readiness(socketEvents(events))) & (events | 24)
	}
	if s.listening {
		if len(s.pending) > 0 {
			return events & 1
		}
		return 0
	}
	ready := events & 4
	if len(s.messages) > 0 || s.shutRead || s.rx != nil && s.rx.ready() {
		ready |= events & 1
	}
	if s.kind != sockDgram && s.peer != nil && (s.peer.closed || s.peer.shutWrite) {
		ready |= events & (1 | 0x2000)
		if s.peer.closed {
			ready |= 16
		}
	}
	return ready
}

func (t *task) sockAddr(family int, ptr, size uint64) ([]byte, int64) {
	if ptr == 0 {
		return nil, -14
	}
	if size < 2 || size > 128 {
		return nil, -22
	}
	b := make([]byte, size)
	if !t.Read(ptr, b) {
		return nil, -14
	}
	domain := int(le.Uint16(b))
	if domain == 0 {
		return b[:2], 0
	}
	if domain != family {
		return nil, -97
	}
	switch domain {
	case afInet:
		if size < 16 {
			return nil, -22
		}
	case afInet6:
		if size < 24 {
			return nil, -22
		}
	case afNetlink:
		if size < 12 {
			return nil, -22
		}
		b = b[:12]
	case afVsock:
		if size < 16 {
			return nil, -22
		}
	case afUnix:
		if len(b) > 110 {
			return nil, -22
		}
		if len(b) > 2 && b[2] != 0 {
			p, _, _ := bytes.Cut(b[2:], []byte{0})
			b = append(append(b[:2], t.abs(string(p))...), 0)
		}
	}
	return b, 0
}
func inetAddr(b []byte) tcpip.FullAddress {
	var a tcpip.FullAddress
	if len(b) < 4 {
		return a
	}
	a.Port = binary.BigEndian.Uint16(b[2:])
	if le.Uint16(b) == afInet6 {
		a.Addr = tcpip.AddrFrom16([16]byte(b[8:24]))
	} else {
		a.Addr = tcpip.AddrFrom4([4]byte(b[4:8]))
	}
	if a.Addr.Unspecified() {
		a.Addr = tcpip.Address{}
	}
	return a
}
func inetBytes(family int, a tcpip.FullAddress) []byte {
	var b [28]byte
	le.PutUint16(b[:], uint16(family))
	binary.BigEndian.PutUint16(b[2:], a.Port)
	if family == afInet6 {
		if a.Addr.Len() == 4 {
			b[18] = 255
			b[19] = 255
			copy(b[20:], a.Addr.AsSlice())
		} else {
			copy(b[8:], a.Addr.AsSlice())
		}
		return b[:]
	}
	copy(b[4:8], a.Addr.AsSlice())
	return b[:16]
}

func (t *task) putSockAddr(addr, length uint64, b []byte) int64 {
	if addr == 0 {
		return 0
	}
	return t.putSockValue(addr, length, b, true)
}

func (t *task) putSockValue(addr, length uint64, b []byte, address bool) int64 {
	var n [4]byte
	if !t.Read(length, n[:]) {
		return -14
	}
	limit := int32(le.Uint32(n[:]))
	if limit < 0 {
		return -22
	}
	copied := min(int(limit), len(b))
	// Socket addresses report their untruncated length, options report bytes copied.
	if address && !t.Put32(length, uint32(len(b))) {
		return -14
	}
	if copied > 0 && !t.Write(addr, b[:copied]) {
		return -14
	}
	if !address && !t.Put32(length, uint32(copied)) {
		return -14
	}
	return 0
}

func (s *socket) address(peer bool) ([]byte, int64) {
	if s.family == afNetlink && (peer || s.local == nil) {
		return netlinkAddr(0), 0
	}
	if s.ep != nil {
		var a tcpip.FullAddress
		var e tcpip.Error
		if peer {
			a, e = s.ep.GetRemoteAddress()
		} else {
			a, e = s.ep.GetLocalAddress()
		}
		if e != nil {
			return nil, socketError(e)
		}
		return inetBytes(s.family, a), 0
	}
	b := s.local
	if peer {
		if s.peer == nil && s.rx == nil {
			return nil, -107
		}
		b = s.remote
	}
	if len(b) == 0 {
		b = []byte{byte(s.family), 0}
	}
	return b, 0
}

func unixPath(b []byte) string {
	if len(b) < 3 {
		return ""
	}
	if b[2] == 0 {
		return string(b[2:])
	}
	name, _, _ := bytes.Cut(b[2:], []byte{0})
	return string(name)
}

func (t *task) bindSocket(s *socket, b []byte) int64 {
	if len(b) < 3 {
		return -22
	}
	if s.ep != nil {
		if err := t.landlockInet(s, b, true); err != 0 {
			return err
		}
		return socketError(s.ep.Bind(inetAddr(b)))
	}
	if len(s.local) != 0 {
		return -22
	}
	if s.family == afNetlink {
		if le.Uint32(b[8:]) != 0 {
			return -95
		}
		return t.bindNetlink(s, le.Uint32(b[4:]))
	}
	if s.family == afUnix {
		name := unixPath(b)
		if name == "" {
			return -22
		}
		if t.unix[name] != nil {
			return -98
		}
		if name[0] != 0 {
			if _, e := t.fs().Lookup(name, false); e == nil {
				return -98
			}
			if err := t.landlockParent(name, llMakeSock); err != 0 {
				return err
			}
			if e := t.fs().Mknod(name, 0140777&^t.Umask); e != nil {
				return errno(e)
			}
		}
		t.unix[name] = s
		s.release = func() { delete(t.unix, name) }
	} else {
		port := le.Uint32(b[4:])
		if port == 0xffffffff || port == 0 {
			for port = 1024; t.vsock[port] != nil; port++ {
			}
			le.PutUint32(b[4:], port)
		}
		if t.vsock[port] != nil {
			return -98
		}
		t.vsock[port] = s
		s.release = func() { delete(t.vsock, port) }
	}
	s.local = b
	return 0
}

func (t *task) connectSocket(f *file, b []byte) int64 {
	s := f.sock
	if s.family == afNetlink {
		return t.connectNetlink(s, b)
	}
	if s.ep != nil {
		if le.Uint16(b) == 0 {
			return socketError(s.ep.Disconnect())
		}
		if err := t.landlockInet(s, b, false); err != 0 {
			return err
		}
		e := socketError(s.ep.Connect(inetAddr(b)))
		if (e == -115 || e == -114) && f.flags&nonblock == 0 {
			if t.socketTimedOut(s.timeout[1]) {
				return -115
			}
			return t.block()
		}
		t.Until = time.Time{}
		return e
	}
	if s.peer != nil || s.rx != nil {
		return -106
	}
	var listener *socket
	if s.family == afUnix {
		name := unixPath(b)
		if name == "" {
			return -22
		}
		listener = t.unix[name]
		if err := t.landlockUnix(listener, name); err != 0 {
			return err
		}
		if listener == nil && name[0] != 0 {
			return -2
		}
		if s.kind == sockDgram && listener != nil && listener.kind == sockDgram {
			s.peer = listener
			s.remote = b
			return 0
		}
	} else {
		if len(b) < 16 {
			return -22
		}
		port, cid := le.Uint32(b[4:]), le.Uint32(b[8:])
		if cid == 2 {
			l := t.hosts[port]
			if l == nil {
				return -111
			}
			if len(l.pending) == cap(l.pending) {
				return -11
			}
			l.pending <- s.pipe()
			s.remote = b
			return 0
		}
		listener = t.vsock[port]
	}
	if listener == nil || !listener.listening {
		return -111
	}
	if s.kind != listener.kind {
		return -91
	}
	conn := &socket{family: s.family, kind: s.kind, local: listener.local, remote: s.local, peer: s, pid: listener.pid, uid: listener.uid, gid: listener.gid}
	conn.passCred = listener.passCred
	s.peer = conn
	s.remote = listener.local
	listener.pending = append(listener.pending, conn)
	t.signalSocket(listener)
	return 0
}

func (t *task) finishSocketIO(f *file) {
	if !t.waiting {
		t.Until = time.Time{}
	}
	t.updateEdges(f)
}

// A partially completed batch returns its count on interruption. Socket calls
// with a timeout are never restarted, even for handlers using SA_RESTART.
func (t *task) interruptSocket() (uint64, bool) {
	if batch := t.mmsg; batch != nil {
		t.mmsg = nil
		if batch.count != 0 {
			return batch.count, true
		}
		if !batch.until.IsZero() {
			return ^uint64(3), true
		}
	}
	f := t.fds[int(t.X[0])]
	if f == nil || f.sock == nil {
		return 0, false
	}
	switch t.X[8] {
	case 63, 64, 65, 66, 202, 203, 206, 207, 211, 212, 242, 243, 269:
		return ^uint64(3), !t.Until.IsZero()
	}
	return 0, false
}

// A concurrent setsockopt can clear the timeout while this call is asleep.
// Keep the original deadline until the call completes.
func (t *task) socketTimedOut(d time.Duration) bool {
	return (d != 0 || !t.Until.IsZero()) && t.timeout(d)
}

func (t *task) sockWait(f *file, flags uint64, write bool) int64 {
	if f.flags&nonblock != 0 || flags&msgDontwait != 0 {
		return -11
	}
	i := 0
	if write {
		i = 1
	}
	if t.socketTimedOut(f.sock.timeout[i]) {
		return -11
	}
	if f.sock.queue != nil && t.wake != nil {
		events := uint16(1)
		if write {
			events = 4
		}
		t.subscribeSocket(f.sock, events, 0)
		return t.blockOnEvent()
	}
	return t.block()
}

type socketWait struct {
	queue *waiter.Queue
	entry waiter.Entry
}

func (t *task) subscribeSocket(s *socket, events, last uint16) {
	// The netstack notifies under its own queue lock. Never take the
	// scheduler lock in the callback, and recheck after subscribing.
	wake, ready := t.wake, t.Kernel.ready
	w := &socketWait{queue: s.queue}
	w.entry = waiter.NewFunctionEntry(socketEvents(events), func(waiter.EventMask) {
		notifyReady(wake)
		notifyReady(ready)
	})
	w.queue.EventRegister(&w.entry)
	t.socketWaits = append(t.socketWaits, w)
	if s.poll(events)&^last != 0 {
		notifyReady(wake)
	}
}

func (t *task) unsubscribeSockets() {
	for _, w := range t.socketWaits {
		w.queue.EventUnregister(&w.entry)
	}
	clear(t.socketWaits)
	t.socketWaits = t.socketWaits[:0]
}

func (t *task) acceptSocket(f *file, addr, size, flags uint64) int64 {
	if flags & ^uint64(nonblock|cloexec) != 0 {
		return -22
	}
	defer t.finishSocketIO(f)
	s := f.sock
	if !s.listening {
		return -22
	}
	var conn *socket
	if s.ep != nil {
		ep, queue, err := s.ep.Accept(nil)
		if err != nil {
			if socketError(err) == -11 {
				return t.sockWait(f, 0, false)
			}
			return socketError(err)
		}
		conn = &socket{family: s.family, kind: s.kind, protocol: s.protocol, ep: ep, queue: queue, timeout: s.timeout, options: maps.Clone(s.options), uid: t.UID, gid: t.GID, pid: t.ID}
	} else {
		if len(s.pending) == 0 {
			return t.sockWait(f, 0, false)
		}
		conn, s.pending = s.pending[0], s.pending[1:]
	}
	b, _ := conn.address(true)
	if e := t.putSockAddr(addr, size, b); e != 0 {
		conn.close()
		return e
	}
	return t.sockFD(conn, int(flags))
}

func (t *task) socketcall(num uint64, args [6]uint64) int64 {
	a, b, c, d, e, g := args[0], args[1], args[2], args[3], args[4], args[5]
	if num == 198 || num == 199 {
		s, err := t.newSocket(int(int32(a)), int(int32(b)), int(int32(c)))
		if err != 0 {
			return err
		}
		if num == 199 && s.family != afUnix {
			s.close()
			return -95
		}
		fd := t.sockFD(s, int(b))
		if num == 198 || fd < 0 {
			return fd
		}
		other, _ := t.newSocket(s.family, s.kind, s.protocol)
		s.peer, other.peer = other, s
		fd2 := t.sockFD(other, int(b))
		if fd2 < 0 {
			t.closefd(int(fd))
			return fd2
		}
		if !t.Put64(d, uint64(fd)|uint64(fd2)<<32) {
			t.closefd(int(fd))
			t.closefd(int(fd2))
			return -14
		}
		return 0
	}
	if !(num >= 200 && num <= 212 || num == 242 || num == 243 || num == 269) {
		return -38
	}
	f := t.fds[int(a)]
	if f == nil {
		return -9
	}
	s := f.sock
	if s == nil {
		return -88
	}
	switch num {
	case 200, 203:
		addr, err := t.sockAddr(s.family, b, c)
		if err != 0 {
			return err
		}
		if num == 200 {
			return t.bindSocket(s, addr)
		}
		return t.connectSocket(f, addr)
	case 201:
		if s.kind == sockDgram || s.family == afNetlink {
			return -95
		}
		if s.ep != nil {
			if err := s.ep.Listen(int(b)); err != nil {
				return socketError(err)
			}
			s.backlog = int(b)
		} else if len(s.local) == 0 {
			return -22
		}
		s.listening = true
		return 0
	case 202:
		return t.acceptSocket(f, b, c, 0)
	case 242:
		return t.acceptSocket(f, b, c, d)
	case 204, 205:
		addr, err := s.address(num == 205)
		if err != 0 {
			return err
		}
		return t.putSockValue(b, c, addr, true)
	case 206, 207:
		return t.socketBuffer(f, b, c, d, e, g, num == 206)
	case 208, 209:
		return t.socketOption(s, b, c, d, e, num == 208)
	case 210:
		if b > 2 {
			return -22
		}
		if s.ep != nil {
			return socketError(s.ep.Shutdown(tcpip.ShutdownFlags(b + 1)))
		}
		if b != 1 {
			s.shutRead = true
		}
		if b != 0 {
			s.shutWrite = true
			if s.tx != nil {
				s.tx.Close()
			}
		}
		return 0
	case 211, 212:
		return t.socketMessage(f, b, c, num == 211)
	case 243, 269:
		return t.socketMessages(f, b, c, d, e, num == 269)
	}
	return -38
}

type messageBatch struct {
	count uint64
	until time.Time
}

func (t *task) socketMessages(f *file, ptr, count, flags, timeout uint64, write bool) int64 {
	batch := t.mmsg
	t.mmsg = nil
	if batch == nil {
		batch = new(messageBatch)
		if !write && timeout != 0 {
			d, err := t.readTimespec(timeout)
			if err != 0 {
				return err
			}
			batch.until = time.Now().Add(d)
		}
	}
	const msgWaitForOne = 0x10000
	for batch.count < min(count, 1024) {
		if batch.count > 0 && !write && flags&msgWaitForOne != 0 {
			flags |= msgDontwait
		}
		h := ptr + 64*batch.count
		n := t.socketMessage(f, h, flags, write)
		if t.waiting {
			if batch.until.IsZero() || time.Now().Before(batch.until) {
				t.mmsg = batch
				return 0
			}
			t.waiting = false
			t.Until = time.Time{}
			break
		}
		if n < 0 || !t.Put32(h+56, uint32(n)) {
			if batch.count == 0 {
				if n < 0 {
					return n
				}
				return -14
			}
			break
		}
		batch.count++
		if !batch.until.IsZero() && !time.Now().Before(batch.until) {
			break
		}
	}
	if !batch.until.IsZero() {
		left := max(time.Until(batch.until), 0)
		if t.words(timeout, uint64(left/time.Second), uint64(left%time.Second)) != 0 {
			return -14
		}
	}
	return int64(batch.count)
}

func (t *task) socketIO(f *file, addr, size uint64, write bool) int64 {
	if size == 0 {
		return 0
	}
	return t.socketBuffer(f, addr, size, 0, 0, 0, write)
}

func (t *task) socketBuffer(f *file, addr, size, flags, ptr, length uint64, write bool) int64 {
	data := make([]byte, min(size, 1<<20))
	if write {
		if !t.Read(addr, data) {
			return -14
		}
		var dest []byte
		if ptr != 0 {
			var err int64
			dest, err = t.sockAddr(f.sock.family, ptr, length)
			if err != 0 {
				return err
			}
		}
		return t.sendSocket(f, message{data: data}, dest, flags)
	}
	msg, n := t.recvSocket(f, data, flags)
	if n < 0 || t.waiting {
		return n
	}
	defer releaseRights(msg.rights)
	if !t.Write(addr, msg.data) {
		return -14
	}
	if err := t.putSockAddr(ptr, length, msg.from); err != 0 {
		return err
	}
	return n
}

func (s *socket) stopAsync() {
	s.async = false
	if s.notify != nil {
		s.queue.EventUnregister(s.notify)
		s.notify = nil
	}
}

func (k *Kernel) setSocketAsync(s *socket, enabled bool) {
	if s.async == enabled {
		return
	}
	if !enabled {
		s.stopAsync()
		return
	}
	s.async = true
	if s.queue == nil {
		return
	}
	// The netstack calls us under a queue lock. Coalesce SIGIOs and deliver
	// outside the callback to avoid inverting the scheduler lock order.
	var pending atomic.Bool
	entry := new(waiter.Entry)
	*entry = waiter.NewFunctionEntry(waiter.ReadableEvents|waiter.EventErr|waiter.EventHUp, func(waiter.EventMask) {
		if pending.Swap(true) {
			return
		}
		go func() {
			k.mu.Lock()
			defer k.mu.Unlock()
			pending.Store(false)
			if s.notify == entry {
				k.signalSocket(s)
			}
		}()
	})
	s.notify = entry
	s.queue.EventRegister(entry)
}

func (k *Kernel) signalSocket(s *socket) {
	if !s.async || s.owner == 0 {
		return
	}
	const sigIO = 29
	if s.owner > 0 {
		if p := k.tasks[s.owner]; p != nil && !p.Exited {
			p.signalTarget(sigIO).signal(sigIO)
		}
		return
	}
	for _, p := range k.tasks {
		if p.ID == p.Group && !p.Exited && p.pgid() == -s.owner {
			p.signalTarget(sigIO).signal(sigIO)
		}
	}
}

func (t *task) setSocketOwner(s *socket, owner int) int64 {
	if owner == -1<<31 {
		return -22
	}
	if owner > 0 && t.tasks[owner] == nil {
		return -3
	}
	if owner < 0 {
		found := false
		for _, p := range t.tasks {
			if p.pgid() == -owner {
				found = true
				break
			}
		}
		if !found {
			return -3
		}
	}
	s.owner = owner
	return 0
}

func (t *task) sendSocket(f *file, msg message, dest []byte, flags uint64) int64 {
	defer t.finishSocketIO(f)
	s := f.sock
	if s.shutWrite {
		return -32
	}
	if s.family == afNetlink {
		return t.sendNetlink(s, msg.data, dest)
	}
	if s.ep != nil {
		if s.protocol == 17 || flags&0x20000000 != 0 && dest != nil {
			if err := t.landlockInet(s, dest, false); err != 0 {
				return err
			}
		}
		opts := tcpip.WriteOptions{More: flags&0x8000 != 0}
		if dest != nil {
			if len(dest) < 4 {
				return -22
			}
			a := inetAddr(dest)
			opts.To = &a
		}
		n, err := s.ep.Write(bytes.NewReader(msg.data), opts)
		if err != nil {
			if socketError(err) == -11 {
				return t.sockWait(f, flags, true)
			}
			return socketError(err)
		}
		return n
	}
	if s.tx != nil {
		if _, e := s.tx.Write(msg.data); e != nil {
			return -32
		}
	} else {
		peer := s.peer
		if len(dest) > 0 && s.family == afUnix && s.kind == sockDgram {
			name := unixPath(dest)
			peer = t.unix[name]
			if peer != s.peer {
				if err := t.landlockUnix(peer, name); err != 0 {
					return err
				}
			}
		}
		if peer == nil {
			return -107
		}
		if peer.closed && s.kind == sockDgram {
			s.peer, s.remote = nil, nil
			return -111
		}
		if peer.closed || peer.shutRead {
			return -32
		}
		if s.kind == sockStream && len(msg.data) == 0 {
			return 0
		}
		// SCM_CREDENTIALS identifies the writer, even on an inherited socket.
		// A pending connection has no inode until accept and always saves it.
		if s.family == afUnix && msg.creds.pid == 0 && (s.passCred || peer.passCred || peer.inode == 0) {
			msg.creds = unixCredentials{uint32(t.tgid()), t.ids(false).Real, t.ids(true).Real}
		}
		for _, r := range msg.rights {
			r.refs++
		}
		msg.from = s.local
		peer.messages = append(peer.messages, msg)
		t.signalSocket(peer)
	}
	return int64(len(msg.data))
}

func (t *task) recvSocket(f *file, b []byte, flags uint64) (message, int64) {
	defer t.finishSocketIO(f)
	s := f.sock
	peek := flags&msgPeek != 0
	var msg message
	if s.shutRead {
		return msg, 0
	}
	switch {
	case s.ep != nil:
		dst := tcpip.SliceWriter(b)
		if len(b) == 0 && s.kind == sockDgram {
			// A zero-length UDP receive still returns the peer. gVisor needs
			// room for one byte to distinguish truncation from a bad buffer.
			dst = make(tcpip.SliceWriter, 1)
		}
		res, e := s.ep.Read(&dst, tcpip.ReadOptions{Peek: peek, NeedRemoteAddr: true})
		if e != nil {
			if socketError(e) == -11 {
				return msg, t.sockWait(f, flags, false)
			}
			return msg, socketError(e)
		}
		if !peek {
			s.ep.ModerateRecvBuf(res.Count)
		}
		msg.data = b[:min(res.Count, len(b))]
		msg.truncated = s.kind == sockDgram && res.Total > len(msg.data)
		msg.from = inetBytes(s.family, res.RemoteAddr)
		msg.hopLimit, msg.hasHopLimit = res.ControlMessages.HopLimit, res.ControlMessages.HasHopLimit
		if flags&msgTrunc != 0 && msg.truncated {
			return msg, int64(res.Total)
		}
	case s.rx != nil:
		s.rx.mu.Lock()
		n := copy(b, s.rx.buf.Bytes())
		if !peek {
			s.rx.buf.Next(n)
		}
		closed := s.rx.closed
		s.rx.mu.Unlock()
		if n == 0 && !closed {
			return msg, t.sockWait(f, flags, false)
		}
		msg.data = b[:n]
		msg.from = s.remote
	case len(s.messages) > 0 && s.kind == sockStream:
		msg = s.recvStream(b, peek)
	case len(s.messages) > 0:
		front := &s.messages[0]
		msg = *front
		total := len(msg.data)
		n := copy(b, msg.data)
		msg.truncated = n < total
		msg.data = b[:n]
		if peek {
			for _, r := range msg.rights {
				r.refs++
			}
		} else {
			*front = message{}
			s.messages = s.messages[1:]
		}
		if flags&msgTrunc != 0 && msg.truncated {
			return msg, int64(total)
		}
	case s.kind != sockDgram && s.peer != nil && (s.peer.closed || s.peer.shutWrite):
		return msg, 0
	case s.peer == nil && s.kind != sockDgram && s.family != afNetlink:
		return msg, -107
	default:
		return msg, t.sockWait(f, flags, false)
	}
	return msg, int64(len(msg.data))
}

// Unix streams stop at the first SCM_RIGHTS record or credential change.
// A partial read consumes rights once but retains the sender's credentials.
func (s *socket) recvStream(b []byte, peek bool) message {
	msg := message{from: s.messages[0].from, creds: s.messages[0].creds}
	copied, consumed := 0, 0
	for i := range s.messages {
		front := &s.messages[i]
		if s.passCred && front.creds != msg.creds {
			break
		}
		n := copy(b[copied:], front.data)
		copied += n
		msg.rights = front.rights
		if peek {
			for _, r := range msg.rights {
				r.refs++
			}
		} else {
			front.rights = nil
			front.data = front.data[n:]
			if len(front.data) == 0 {
				*front = message{}
				consumed++
			}
		}
		if copied == len(b) || len(msg.rights) != 0 {
			break
		}
	}
	s.messages = s.messages[consumed:]
	msg.data = b[:copied]
	return msg
}

func (t *task) readCredentials(ptr uint64, creds *unixCredentials) int64 {
	var raw [12]byte
	if !t.Read(ptr, raw[:]) {
		return -14
	}
	pid, uid, gid := le.Uint32(raw[:]), le.Uint32(raw[4:]), le.Uint32(raw[8:])
	if uid == ^uint32(0) || gid == ^uint32(0) {
		return -22
	}
	if pid != uint32(t.tgid()) && !t.hasCapability(capSysAdmin) ||
		!t.ids(false).contains(uid) && !t.hasCapability(capSetUID) ||
		!t.ids(true).contains(gid) && !t.hasCapability(capSetGID) {
		return -1
	}
	if pid != uint32(t.tgid()) && t.tasks[int(pid)] == nil {
		return -3
	}
	*creds = unixCredentials{pid, uid, gid}
	return 0
}

func (t *task) socketMessage(f *file, h, flags uint64, write bool) int64 {
	var head [56]byte
	if !t.Read(h, head[:]) {
		return -14
	}
	addr, addrlen := le.Uint64(head[:]), uint64(le.Uint32(head[8:]))
	iov, count := le.Uint64(head[16:]), le.Uint64(head[24:])
	control, length := le.Uint64(head[32:]), le.Uint64(head[40:])
	if count > 1024 {
		return -90
	}
	var total uint64
	type part struct{ ptr, size uint64 }
	parts := make([]part, count)
	for i := range count {
		var x [16]byte
		if !t.Read(iov+16*i, x[:]) {
			return -14
		}
		p := part{le.Uint64(x[:]), le.Uint64(x[8:])}
		p.size = min(p.size, (1<<20)-total)
		parts[i] = p
		total += p.size
	}
	data := make([]byte, total)
	if write {
		var dest []byte
		if addr != 0 {
			var e int64
			dest, e = t.sockAddr(f.sock.family, addr, addrlen)
			if e != 0 {
				return e
			}
		}
		msg := message{data: data}
		for _, p := range parts {
			if !t.Read(p.ptr, data[:p.size]) {
				return -14
			}
			data = data[p.size:]
		}
		for length >= 16 {
			var ch [16]byte
			if !t.Read(control, ch[:]) {
				return -14
			}
			size := le.Uint64(ch[:])
			if size < 16 || size > length {
				return -22
			}
			level, kind := le.Uint32(ch[8:]), le.Uint32(ch[12:])
			switch {
			case level == 1 && kind == scmCredentials && f.sock.family == afUnix:
				if size != 28 {
					return -22
				}
				if err := t.readCredentials(control+16, &msg.creds); err != 0 {
					return err
				}
			case level == 1 && kind == scmRights:
				for i := uint64(16); i+4 <= size; i += 4 {
					var raw [4]byte
					if !t.Read(control+i, raw[:]) {
						return -14
					}
					r := t.fds[int(le.Uint32(raw[:]))]
					if r == nil {
						return -9
					}
					msg.rights = append(msg.rights, r)
				}
			}
			step := (size + 7) &^ 7
			if step >= length || step == 0 {
				break
			}
			control += step
			length -= step
		}
		return t.sendSocket(f, msg, dest, flags)
	}
	msg, n := t.recvSocket(f, data, flags)
	if n < 0 || t.waiting {
		return n
	}
	defer releaseRights(msg.rights)
	data = msg.data
	for _, p := range parts {
		if len(data) == 0 {
			break
		}
		num := min(len(data), int(p.size))
		if !t.Write(p.ptr, data[:num]) {
			return -14
		}
		data = data[num:]
	}
	if e := t.putSockAddr(addr, h+8, msg.from); e != 0 {
		return e
	}
	if err := t.putSocketControl(f.sock, msg, h, control, length, flags); err != 0 {
		return err
	}
	return n
}

func (t *task) putSocketControl(s *socket, msg message, h, control, length, flags uint64) int64 {
	var written uint64
	outFlags := uint32(flags) & msgCmsgCloexec
	if msg.truncated {
		outFlags |= msgTrunc
	}
	putControl := func(level, kind uint32, data []byte) bool {
		if control == 0 || length < 16 {
			outFlags |= msgCtrunc
			return true
		}
		size := uint64(16 + len(data))
		if length < size {
			outFlags |= msgCtrunc
			size = length
		}
		var header [16]byte
		le.PutUint64(header[:], size)
		le.PutUint32(header[8:], level)
		le.PutUint32(header[12:], kind)
		if !t.Write(control, header[:]) || !t.Write(control+16, data[:size-16]) {
			return false
		}
		step := min(length, (size+7)&^7)
		written += step
		control += step
		length -= step
		return true
	}
	if s.passCred && (msg.data != nil || s.kind == sockStream) {
		cred := msg.creds
		if cred.pid == 0 && msg.data != nil {
			// SO_PASSCRED was enabled after this send.
			cred.uid, cred.gid = 65534, 65534
		}
		var data [12]byte
		le.PutUint32(data[:], cred.pid)
		le.PutUint32(data[4:], cred.uid)
		le.PutUint32(data[8:], cred.gid)
		if !putControl(1, scmCredentials, data[:]) {
			return -14
		}
	}
	if len(msg.rights) != 0 {
		num := 0
		if length >= 20 && control != 0 {
			num = min(int((length-16)/4), len(msg.rights))
			buf := make([]byte, 4*num)
			for j, r := range msg.rights[:num] {
				fd := t.addfd(r, 0, flags&msgCmsgCloexec != 0)
				if fd < 0 {
					num = j
					break
				}
				le.PutUint32(buf[j*4:], uint32(fd))
			}
			if num != 0 && !putControl(1, scmRights, buf[:4*num]) {
				for j := range num {
					t.closefd(int(le.Uint32(buf[j*4:])))
				}
				return -14
			}
		}
		if num < len(msg.rights) {
			outFlags |= msgCtrunc
		}
	}
	if msg.hasHopLimit {
		kind := uint32(52) // IPV6_HOPLIMIT
		if s.options[[2]uint64{41, 8}] != 0 {
			kind = 8 // IPV6_2292HOPLIMIT
		}
		if !putControl(41, kind, []byte{msg.hopLimit, 0, 0, 0}) {
			return -14
		}
	}
	if !t.Put64(h+40, written) || !t.Put32(h+48, outFlags) {
		return -14
	}
	return 0
}

func (t *task) socketOption(s *socket, level, key, ptr, length uint64, write bool) int64 {
	const soRightsNoTrunc = 85 // Last SOL_SOCKET option in Linux 7.3.
	if level == 1 && (key == 0 || key > soRightsNoTrunc) {
		return -92 // ENOPROTOOPT
	}
	if level == 1 && (key == 66 || key == 67) { // *_TIMEO_NEW and *_TIMEO_OLD share the arm64 timeval layout.
		key -= 46
	}
	if level == 58 && key == 1 && s.ep != nil { // ICMP6_FILTER
		var filter tcpip.ICMPv6Filter
		var data [32]byte
		if write {
			if !t.Read(ptr, data[:min(length, 32)]) {
				return -14
			}
			for i := range filter.DenyType {
				filter.DenyType[i] = le.Uint32(data[4*i:])
			}
			return socketError(s.ep.SetSockOpt(&filter))
		}
		if err := s.ep.GetSockOpt(&filter); err != nil {
			return socketError(err)
		}
		for i, v := range filter.DenyType {
			le.PutUint32(data[4*i:], v)
		}
		return t.putSockValue(ptr, length, data[:], false)
	}
	id := [2]uint64{level, key}
	var b [16]byte
	if write {
		if length < 4 {
			return -22
		}
		if !t.Read(ptr, b[:min(16, length)]) {
			return -14
		}
		val := int(le.Uint32(b[:]))
		if level == 1 {
			switch key {
			case 3, 4, 17, 19, 30, 38, 39: // read-only SOL_SOCKET options
				return -92
			case 7, 8: // SO_SNDBUF, SO_RCVBUF include kernel bookkeeping.
				const maxRequest = 4 << 20 // Linux 7.3 reference wmem_max and rmem_max.
				minimum := 2304            // TCP_SKB_MIN_TRUESIZE on both reference kernels.
				if key == 7 {
					minimum *= 2
				}
				val = max(minimum, 2*min(val, maxRequest))
			case 16: // SO_PASSCRED
				if s.family == afUnix {
					s.passCred = val != 0
					return 0
				}
			case 18: // SO_RCVLOWAT
				val = max(1, min(val, 1<<31-1))
				if size := s.options[[2]uint64{1, 8}]; s.ep != nil && s.kind == sockStream && size != 0 {
					val = min(val, size/2)
				}
			}
		}
		if s.options == nil {
			s.options = map[[2]uint64]int{}
		}
		if level == 1 && (key == 20 || key == 21) {
			if length < 16 {
				return -22
			}
			if le.Uint64(b[8:]) >= 1e6 {
				return -33
			}
			duration, valid := timerDuration(b[:], time.Microsecond)
			if !valid {
				duration = -1 // Negative seconds select an immediate timeout.
			}
			s.timeout[key-20] = duration
			return 0
		}
		if s.ep != nil {
			opts := s.ep.SocketOptions()
			switch id {
			case [2]uint64{1, 2}:
				opts.SetReuseAddress(val != 0)
			case [2]uint64{1, 6}:
				opts.SetBroadcast(val != 0)
			case [2]uint64{1, 7}:
				opts.SetSendBufferSize(int64(val), true)
			case [2]uint64{1, 8}:
				opts.SetReceiveBufferSize(int64(val), true)
			case [2]uint64{1, 9}:
				opts.SetKeepAlive(val != 0)
			case [2]uint64{1, 15}:
				opts.SetReusePort(val != 0)
			case [2]uint64{6, 1}:
				opts.SetDelayOption(val == 0)
			case [2]uint64{41, 26}:
				opts.SetV6Only(val != 0)
			case [2]uint64{41, 8}, [2]uint64{41, 51}:
				opts.SetReceiveHopLimit(val != 0)
			}
		}
		s.options[id] = val
		return 0
	}
	val := s.options[id]
	if level == 1 {
		switch key {
		case 3:
			val = s.kind
		case 4:
			if s.ep != nil {
				val = int(-socketError(s.ep.LastError()))
			}
		case 7, 8:
			if val == 0 {
				val = 212992
			}
		case 16:
			if s.passCred {
				val = 1
			}
		case 17:
			if peer := s.peer; peer != nil {
				le.PutUint32(b[:], uint32(peer.pid))
				le.PutUint32(b[4:], peer.uid)
				le.PutUint32(b[8:], peer.gid)
			}
			return t.putSockValue(ptr, length, b[:12], false)
		case 18, 19:
			val = max(1, val)
		case 20, 21:
			d := s.timeout[key-20]
			le.PutUint64(b[:], uint64(d/time.Second))
			le.PutUint64(b[8:], uint64(d%time.Second/time.Microsecond))
			return t.putSockValue(ptr, length, b[:], false)
		case 30:
			if s.listening {
				val = 1
			}
		case 38:
			val = s.protocol
		case 39:
			val = s.family
		}
	}
	le.PutUint32(b[:], uint32(val))
	return t.putSockValue(ptr, length, b[:4], false)
}

type vsPort uint32

func (p vsPort) Network() string { return "vsock" }
func (p vsPort) String() string  { return strconv.FormatUint(uint64(p), 10) }

type vsListener struct {
	k       *Kernel
	port    uint32
	pending chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (l *vsListener) Addr() net.Addr { return vsPort(l.port) }
func (l *vsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pending:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.k.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *vsListener) shutdown() {
	l.once.Do(func() {
		delete(l.k.hosts, l.port)
		close(l.done)
		for {
			select {
			case c := <-l.pending:
				c.Close()
			default:
				return
			}
		}
	})
}
func (l *vsListener) Close() error {
	l.k.mu.Lock()
	defer l.k.mu.Unlock()
	l.shutdown()
	return nil
}

func (s *socket) pipe() net.Conn {
	host, local := net.Pipe()
	s.rx, s.tx = newStream(), newStream()
	go func() { io.Copy(s.rx, local); s.rx.Close(); s.tx.Close() }()
	go func() { io.Copy(local, s.tx); local.Close() }()
	return host
}
func (k *Kernel) ListenVsock(port uint32) (net.Listener, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if k.hosts[port] != nil {
		return nil, fmt.Errorf("vsock port %d in use", port)
	}
	l := &vsListener{k: k, port: port, pending: make(chan net.Conn, 128), done: make(chan struct{})}
	k.hosts[port] = l
	return l, nil
}
func (k *Kernel) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l := k.vsock[port]
	if l == nil || !l.listening {
		return nil, fmt.Errorf("no guest listener at vsock port %d", port)
	}
	remote := make([]byte, 16)
	le.PutUint16(remote, afVsock)
	le.PutUint32(remote[8:], 2)
	s := &socket{family: afVsock, kind: sockStream, local: l.local, remote: remote}
	l.pending = append(l.pending, s)
	k.signalSocket(l)
	return s.pipe(), nil
}

func (s *socket) available() int {
	if s.ep != nil {
		n, _ := s.ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
		return n
	}
	if s.rx != nil {
		s.rx.mu.Lock()
		defer s.rx.mu.Unlock()
		return s.rx.buf.Len()
	}
	n := 0
	for _, msg := range s.messages {
		n += len(msg.data)
		if s.kind != sockStream {
			break
		}
	}
	return n
}
