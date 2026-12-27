package linux

import "testing"

func TestPipeCapacity(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -22, 59, 0x1000, 0x40)
	checkCall(t, p, 0, 59, 0x1000, nonblock|cloexec)
	checkCall(t, p, pipeSize, 25, 0, 1032)
	checkCall(t, p, -22, 25, 0, 1031, 0xffffffff)
	checkCall(t, p, -1, 25, 0, 1031, 1<<20+1)
	checkCall(t, p, 8192, 25, 0, 1031, 4097)
	checkCall(t, p, 8192, 25, 1, 1032)
	checkCall(t, p, 8192, 64, 1, 0x2000, 9000)
	checkCall(t, p, -11, 64, 1, 0x2000, 1)
	checkCall(t, p, -16, 25, 0, 1031, 4096)
	if p.ready(1, 4) != 0 {
		t.Fatal("full pipe writable")
	}
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 8192, 25, 1, 1032)
	checkCall(t, q, -11, 64, 1, 0x2000, 1)
	checkCall(t, q, 4096, 63, 0, 0x2000, 4096)
	if q.ready(1, 4) != 4 {
		t.Fatal("writer did not see freed space")
	}
	checkCall(t, q, 4096, 25, 1, 1031, 1)
	checkCall(t, q, 4096, 25, 0, 1032)
	checkCall(t, q, -11, 64, 1, 0x2000, 1)
}

func TestNotificationDescriptorABI(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 19, 0, nonblock|cloexec|1)
	checkCall(t, p, 1, 74, 0xffffffff, 0x1000, 8, nonblock|cloexec)
	checkCall(t, p, 2, 20, cloexec)
	checkCall(t, p, 2|nonblock, 25, 0, 3)
	checkCall(t, p, 2|nonblock, 25, 1, 3)
	checkCall(t, p, 2, 25, 2, 3)
	checkCall(t, p, -9, 25, 2, 1032)
	checkCall(t, p, -22, 64, 1, 0x1000, 128)
	for _, num := range []uint64{22, 441} {
		checkCall(t, p, -22, num, 2, 0x1200, 1, 0, 0x1100, 7)
		checkCall(t, p, -14, num, 2, 0x1200, 1, 0, 0x9000, 8)
	}
	p.Put64(0x1100, 1)
	checkCall(t, p, -22, 64, 0, 0x1100, 16)
	p.Put64(0x1100, ^uint64(1))
	checkCall(t, p, 8, 64, 0, 0x1100, 8)
	p.Put64(0x1100, 1)
	checkCall(t, p, -11, 64, 0, 0x1100, 8)
	checkCall(t, p, 8, 63, 0, 0x1100, 16)
	checkCall(t, p, 8, 64, 0, 0x1100, 8)
	checkCall(t, p, 3, 25, 0, 1030, 0)
	checkCall(t, p, 0, 25, 3, 4, 0x441)
	checkCall(t, p, 0x402, 25, 0, 3)
}

func TestPidfdSignalScope(t *testing.T) {
	p := notificationTask(t)
	p.Mask = 1 << 9
	checkCall(t, p, 0, 434, uint64(p.ID), nonblock)
	checkCall(t, p, -22, 424, 0, 0, 0, 3)
	checkCall(t, p, -22, 424, 100, 0, 0, 8)
	checkCall(t, p, -22, 438, 100, 1, 1)
	checkCall(t, p, 0, 424, ^uint64(9999), 0, 0, 0)
	checkCall(t, p, 0, 424, ^uint64(10000), 0, 0, 0)
	for _, scope := range []uint64{1, 2, 4} {
		checkCall(t, p, 0, 424, 0, 10, 0, scope)
		if p.Pending != 1<<9 {
			t.Fatalf("signal pending for scope %d: %x", scope, p.Pending)
		}
		info := p.dequeueSignal(10)
		if (info.Code == -6) != (scope == 1) {
			t.Fatalf("scope %d: si_code=%d", scope, info.Code)
		}
	}
}

func TestSetAppendSharedPosition(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.Mount(t.TempDir(), "/mnt", false); err != nil {
		t.Fatal(err)
	}
	if !p.Write(0x1000, []byte("XY")) {
		t.Fatal("write buffer")
	}
	for _, name := range []string{"/tmp/log", "/mnt/log"} {
		for _, flags := range []int{2, 0x402} {
			if err := p.FS.WriteFile(name, []byte("abc"), 0644); err != nil {
				t.Fatal(err)
			}
			if fd := p.open(name, flags, 0); fd != 0 {
				t.Fatal(fd)
			}
			checkCall(t, p, 0, 62, 0, 0, 1)
			checkCall(t, p, 1, 23, 0)
			checkCall(t, p, 0, 25, 1, 4, 0x400)
			checkCall(t, p, 0x402, 25, 0, 3)
			checkCall(t, p, 1, 64, 0, 0x1000, 1)
			checkCall(t, p, 4, 62, 1, 0, 1)
			checkCall(t, p, 0, 62, 1, 0, 0)
			// Linux pwrite appends but leaves the shared position unchanged.
			checkCall(t, p, 1, 68, 1, 0x1001, 1, 0)
			checkCall(t, p, 0, 62, 0, 0, 1)
			checkCall(t, p, 0, 25, 0, 4, 0)
			checkCall(t, p, 1, 64, 1, 0x1001, 1)
			checkCall(t, p, 1, 62, 0, 0, 1)
			checkCall(t, p, 0, 57, 0)
			checkCall(t, p, 0, 57, 1)
			if data, err := p.FS.ReadFile(name); err != nil || string(data) != "YbcXY" {
				t.Fatalf("%s flags=%#x: %q, %v", name, flags, data, err)
			}
		}
	}
}

func TestAppendRespectsGrowSeal(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 279, 0x1100, 2)
	checkCall(t, p, 0, 46, 0, 32)
	checkCall(t, p, 0, 25, 0, 1033, sealGrow)
	checkCall(t, p, 0, 25, 0, 4, 0x400)
	checkCall(t, p, -1, 64, 0, 0x1000, 1)
	checkCall(t, p, 0, 62, 0, 0, 1)
}
