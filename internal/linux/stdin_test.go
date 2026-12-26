package linux

import (
	"os"
	"testing"
	"time"
)

func TestHostStdinReadv(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	p := notificationTask(t)
	in := newStream()
	in.source = r
	p.fds[0] = &file{refs: 1, input: in, flags: nonblock}
	checkCall(t, p, -11, 63, 0, 0x1100, 1)
	if _, err := w.WriteString("xy"); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 0, 29, 0, 0x541b, 0x1200)
	if p.Uint64(0x1200) != 2 || p.ready(0, 1) != 1 {
		t.Fatal("poll and FIONREAD must observe both bytes without consuming them")
	}
	p.words(0x1000, 0x1100, 1, 0x1101, 1)
	checkBlocked(t, p, 65, 0, 0x1000, 2)
	select {
	case <-in.wake:
	case <-time.After(5 * time.Second):
		t.Fatal("host read did not complete")
	}
	checkCall(t, p, 1, 65, 0, 0x1000, 2)
	checkCall(t, p, 0, 29, 0, 0x541b, 0x1200)
	if p.Uint64(0x1100) != 'x' || p.Uint64(0x1200) != 1 {
		t.Fatal("partial readv consumed the next byte")
	}
}
