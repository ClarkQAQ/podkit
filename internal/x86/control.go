package x86

import x "golang.org/x/arch/x86/x86asm"

func (s *instruction) push(v uint64, n int) {
	addr := s.R[sp] - uint64(n)
	s.store(addr, n, v)
	if s.err == nil {
		s.R[sp] = addr
	}
}

func (s *instruction) stack() {
	n := 8
	if s.DataSize == 16 {
		n = 2
	}
	a := s.Args[0]
	switch s.Op {
	case x.PUSH:
		s.push(s.read(a), n)
	case x.PUSHF, x.PUSHFQ:
		s.push(s.RFLAGS&^0x30000|2, n)
	case x.POP, x.POPF, x.POPFQ:
		orig := s.R[sp]
		v := s.load(orig, n)
		if s.err != nil {
			return
		}
		s.R[sp] += uint64(n)
		if s.Op == x.POP {
			s.write(a, v)
			if s.err != nil {
				s.R[sp] = orig
			}
		} else {
			user := mask(n*8) & 0x244dd5
			s.RFLAGS = s.RFLAGS&^user | v&user | 2
		}
	case x.LEAVE:
		v := s.load(s.R[bp], n)
		if s.err == nil {
			s.R[sp] = s.R[bp] + uint64(n)
			s.set(bp, n*8, v)
		}
	case x.CALL:
		v := s.read(a)
		s.push(s.next, 8)
		s.next = v
	case x.RET:
		v := s.load(s.R[sp], 8)
		if s.err != nil {
			return
		}
		s.next = v
		s.R[sp] += 8
		if a != nil {
			s.R[sp] += s.read(a) & 65535
		}
	}
}

func (s *instruction) loop() {
	n := s.AddrSize
	v := s.R[cx] & mask(n)
	take := v == 0
	if s.Op == x.LOOP || s.Op == x.LOOPE || s.Op == x.LOOPNE {
		v = (v - 1) & mask(n)
		s.set(cx, n, v)
		take = v != 0 && (s.Op == x.LOOP || (s.Op == x.LOOPE) == (s.RFLAGS&ZF != 0))
	}
	if take {
		s.next = s.read(s.Args[0])
	}
}

func (s *instruction) stringOp() {
	var rep byte
	for _, p := range s.Prefix {
		if p == 0 {
			break
		}
		if byte(p) == 0xf2 || byte(p) == 0xf3 {
			rep = byte(p)
		}
	}
	count := s.R[cx] & mask(s.AddrSize)
	if rep != 0 && count == 0 {
		return
	}
	n := s.DataSize / 8
	if s.Opcode>>24&1 == 0 {
		n = 1
	}
	src, dst, cmp := false, false, false
	switch s.Op {
	case x.MOVSB, x.MOVSW, x.MOVSD, x.MOVSQ:
		src, dst = true, true
		v := s.load(s.addr(s.Args[1].(x.Mem)), n)
		s.store(s.addr(s.Args[0].(x.Mem)), n, v)
	case x.LODSB, x.LODSW, x.LODSD, x.LODSQ:
		src = true
		v := s.load(s.addr(s.Args[1].(x.Mem)), n)
		if s.err == nil {
			s.set(ax, n*8, v)
		}
	case x.STOSB, x.STOSW, x.STOSD, x.STOSQ:
		dst = true
		s.store(s.addr(s.Args[0].(x.Mem)), n, s.R[ax])
	case x.CMPSB, x.CMPSW, x.CMPSD, x.CMPSQ, x.SCASB, x.SCASW, x.SCASD, x.SCASQ:
		dst, cmp = true, true
		a := s.R[ax] & mask(8*n)
		if m, ok := s.Args[0].(x.Mem); ok {
			src = true
			a = s.load(s.addr(m), n)
		}
		b := s.load(s.addr(s.Args[1].(x.Mem)), n)
		s.sub(a, b, 0, n*8)
	}
	if s.err != nil {
		return
	}
	if s.RFLAGS&DF != 0 {
		n = -n
	}
	if src {
		s.set(si, s.AddrSize, s.R[si]+uint64(n))
	}
	if dst {
		s.set(di, s.AddrSize, s.R[di]+uint64(n))
	}
	if rep != 0 {
		s.set(cx, s.AddrSize, count-1)
		if count != 1 && (!cmp || (s.RFLAGS&ZF != 0) == (rep == 0xf3)) {
			s.next = s.RIP
		}
	}
}

func (c *CPU) cpuid() {
	var a, b, d, e uint64
	switch uint32(c.R[ax]) {
	case 0:
		a, b, d, e = 13, 0x756e6547, 0x49656e69, 0x6c65746e // GenuineIntel
	case 1:
		a, b = 0x000006a0, 8<<8|1<<16
		d = 1<<0 | 1<<4 | 1<<8 | 1<<15 | 1<<19 | 1<<23 | 1<<24 | 1<<25 | 1<<26
		e = 1<<13 | 1<<23 | 1<<26 | 1<<27 // CMPXCHG16B, POPCNT, XSAVE, OSXSAVE
	case 7:
		if uint32(c.R[cx]) == 0 {
			e = 1<<3 | 1<<4 // PKU, OSPKE
		}
	case 13:
		switch uint32(c.R[cx]) {
		case 0:
			a, b, e = XStateMask, XStateSize, XStateSize
		case 9:
			a, b = 8, pkruOffset
		}
	case 0x80000000:
		a = 0x80000008
	case 0x80000001:
		d = 1<<11 | 1<<20 | 1<<29
		e = 1 // SYSCALL, NX, long mode, LAHF
	case 0x80000008:
		a = 48<<8 | 40
	}
	c.R[ax], c.R[bx], c.R[dx], c.R[cx] = a, b, d, e
}
