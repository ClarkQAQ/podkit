package linux

import "encoding/binary"

func (d landlockDomain) allowsPort(port uint16, access uint64) bool {
	for _, r := range d {
		if r.Net&access&^r.Ports[port] != 0 {
			return false
		}
	}
	return true
}

func (t *task) landlockInet(s *socket, b []byte, bind bool) int64 {
	if len(t.Landlock) == 0 {
		return 0
	}
	var access uint64
	switch s.protocol {
	case 6:
		access = llConnectTCP
		if bind {
			access = llBindTCP
		}
	case 17:
		access = llConnectUDP
		if bind {
			access = llBindUDP
		}
	default:
		return 0
	}
	if b != nil {
		if len(b) < 4 {
			return -22
		}
		if !t.Landlock.allowsPort(binary.BigEndian.Uint16(b[2:]), access) {
			return -13
		}
	}
	if access == llConnectUDP && !t.Landlock.allowsPort(0, llBindUDP) {
		addr, err := s.ep.GetLocalAddress()
		if err != nil {
			return socketError(err)
		}
		if addr.Port == 0 {
			return -13
		}
	}
	return 0
}

func (t *task) landlockUnix(other *socket, name string) int64 {
	if len(t.Landlock) == 0 || other == nil || name == "" {
		return 0
	}
	var denied landlockDenials
	if name[0] != 0 {
		if node, err := t.fs().Lookup(name, true); err == nil {
			name = node.Path()
		}
		denied = t.landlockPath(name)
	}
	for i, r := range t.Landlock {
		if t.Landlock.contains(other.landlock, i) {
			continue
		}
		if name[0] == 0 && r.Scope&llUnixScope != 0 {
			return -1
		}
		if denied[i]&llResolveUnix != 0 {
			return -13
		}
	}
	return 0
}
