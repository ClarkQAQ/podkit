package linux

import "testing"

func TestPositionedVectors(t *testing.T) {
	p := socketTask(t, nil)
	fd := p.open("/tmp/vectors", 0x42, 0600)
	if fd < 0 {
		t.Fatal(fd)
	}
	p.words(0x1100, 0x1200, 3, 0x1300, 2)
	p.Write(0x1200, []byte("abc"))
	p.Write(0x1300, []byte("de"))
	checkCall(t, p, 5, 287, uint64(fd), 0x1100, 2, 8, 0, 0x20)
	checkCall(t, p, 0, 62, uint64(fd), 0, 1)
	p.words(0x1100, 0x1400, 5)
	checkCall(t, p, 5, 286, uint64(fd), 0x1100, 1, 8)
	if p.Uint64(0x1400) != 0x6564636261 {
		t.Fatal("positioned read")
	}
	checkCall(t, p, 5, 287, uint64(fd), 0x1100, 1, ^uint64(0))
	checkCall(t, p, 5, 62, uint64(fd), 0, 1)
	checkCall(t, p, -14, 286, uint64(fd), 0x9000, 1, 0)
	checkCall(t, p, -95, 287, uint64(fd), 0x1100, 1, 0, 0, 0x100)
}

func TestEmptyPathAndResidency(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, -2, 56, 0xffffff9c, 0x1100, 0)
	checkCall(t, p, -2, 79, 0xffffff9c, 0x1100, 0x1200, 0)
	checkCall(t, p, 0, 79, 0xffffff9c, 0x1100, 0x1200, 4096)
	p.Write(0x3000, []byte{1})
	checkCall(t, p, 0, 232, 0x2000, 8192, 0x1500)
	if p.Uint64(0x1500) != 0x100 {
		t.Fatal("mincore")
	}
	checkCall(t, p, -12, 232, 0x5000, 1, 0x1500)
	checkCall(t, p, -22, 232, 0x2001, 1, 0x1500)
}

func TestPipeNonblockingIoctl(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 59, 0x1100)
	fd := p.Uint64(0x1100) & 0xffffffff
	checkCall(t, p, 2, 23, fd)
	p.Put32(0x1200, 1)
	checkCall(t, p, 0, 29, fd, 0x5421, 0x1200)
	checkCall(t, p, -11, 63, 2, 0x1300, 1)
	p.Put32(0x1200, 0)
	checkCall(t, p, 0, 29, 2, 0x5421, 0x1200)
	checkCall(t, p, 0, 25, fd, 3)
	checkCall(t, p, -14, 29, fd, 0x5421, 0x9000)
}
