package linux

import "testing"

func TestPersonalityABI(t *testing.T) {
	p := notificationTask(t)
	p.Platform = "linux/arm64"
	checkCall(t, p, -22, 92, 8)
	checkCall(t, p, -22, 92, 8|1<<20)
	checkCall(t, p, 0, 92, ^uint64(0))
	p.Platform = "linux/amd64"
	checkCall(t, p, 0, 92, 8)
	checkCall(t, p, 0, 160, 0x1100)
	if machine, ok := p.String(0x1100 + 4*(UTSNameLen+1)); !ok || machine != "i686" {
		t.Fatalf("uname machine with PER_LINUX32 = %q", machine)
	}
	checkCall(t, p, 8, 92, 0)
	if p.machineName() != "x86_64" {
		t.Fatal("personality not restored")
	}
}

func TestCredentialABIRoundtrip(t *testing.T) {
	const omit = ^uint64(0)
	p := notificationTask(t)
	checkCall(t, p, -22, 146, omit)
	checkCall(t, p, -22, 144, omit)
	checkCall(t, p, -1, 145, 1, omit)
	checkCall(t, p, -1, 149, omit, omit, 1)
	checkCall(t, p, -1, 159, 65537, 1)
	checkCall(t, p, 0, 151, 1)
	checkCall(t, p, 0, 151, omit)
	p.EffectiveCaps = 1<<capSetUID | 1<<capSetGID
	p.PermittedCaps = p.EffectiveCaps
	p.Put32(0x1100, 42)
	p.Put32(0x1104, 17)
	checkCall(t, p, 0, 159, 2, 0x1100)
	checkCall(t, p, 2, 158, 2, 0x1200)
	if p.Uint64(0x1200) != 42<<32|17 {
		t.Fatal("supplementary groups not sorted")
	}
	p.Put32(0x1104, ^uint32(0))
	checkCall(t, p, -22, 159, 2, 0x1100)
	checkCall(t, p, 0, 149, 7, 8, 9)
	checkCall(t, p, 0, 147, 10, 11, 0)
	if p.EffectiveCaps != 0 || p.PermittedCaps == 0 {
		t.Fatal("lost permitted capabilities while saved UID is root")
	}
	checkCall(t, p, 10, 174)
	checkCall(t, p, 11, 175)
	checkCall(t, p, 7, 176)
	checkCall(t, p, 8, 177)
	checkCall(t, p, 8, 152, 9)
	checkCall(t, p, 0, 149, omit, omit, omit)
	checkCall(t, p, 9, 152, omit)
	checkCall(t, p, -1, 143, 9, omit)
	checkCall(t, p, 0, 143, omit, 9)
	checkCall(t, p, 0, 150, 0x1200, 0x1204, 0x1208)
	if p.Uint64(0x1200) != 9<<32|7 || uint32(p.Uint64(0x1208)) != 9 {
		t.Fatal("setregid did not preserve real and update saved GID")
	}
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, 0, 148, 0x1200, 0x1204, 0x1208)
	if p.Uint64(0x1200) != 11<<32|10 || uint32(p.Uint64(0x1208)) != 0 {
		t.Fatal("snapshot lost real, effective or saved UID")
	}
	checkCall(t, p, 0, 146, 0)
	if p.EffectiveCaps == 0 {
		t.Fatal("saved root UID did not restore effective capabilities")
	}
	checkCall(t, p, 0, 146, 1000)
	if p.PermittedCaps != 0 || p.EffectiveCaps != 0 {
		t.Fatal("permanent UID drop retained capabilities")
	}
}

func TestTaskSchedulingABI(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -13, 140, 0, 0, ^uint64(0))
	p.words(0x1100, 21, 21)
	checkCall(t, p, -1, 261, 0, 13, 0x1100, 0)
	p.EffectiveCaps = 1 << capSysResource
	checkCall(t, p, 0, 261, 0, 13, 0x1100, 0)
	p.EffectiveCaps = 0
	checkCall(t, p, 0, 140, 0, 0, ^uint64(0))
	checkCall(t, p, -13, 140, 0, 0, ^uint64(1))
	checkCall(t, p, -3, 261, 1<<30, 16, 0, 0)
	checkCall(t, p, -14, 261, 1<<30, 16, 1, 0)
	checkCall(t, p, -14, 118, 1<<30, 1)
	checkCall(t, p, -14, 119, 1<<30, 0, 1)
	checkCall(t, p, -14, 274, 1<<30, 1, 0)
	checkCall(t, p, -22, 275, 1<<30, 0x1100, 47, 0)
	for _, nr := range []uint64{118, 119, 120, 121, 127, 274, 275} {
		checkCall(t, p, -22, nr, ^uint64(0), 0x1100, 0x1200)
	}
	for _, nr := range []uint64{118, 119, 121, 274, 275} {
		checkCall(t, p, -22, nr, 0, 0, 0)
	}
	p.Put32(0x1100, 47)
	checkCall(t, p, -7, 274, 0, 0x1100)
	if uint32(p.Uint64(0x1100)) != 56 {
		t.Fatal("sched_setattr failed to publish supported size")
	}
	p.Put32(0x1100, 57)
	p.Put32(0x1138, 1)
	checkCall(t, p, -7, 274, 0, 0x1100)
	if uint32(p.Uint64(0x1100)) != 56 {
		t.Fatal("sched_setattr accepted unknown extension")
	}
	q := ipcPeer(p)
	q.PGID = p.ID
	p.Nice, q.Nice = 10, 5
	checkCall(t, p, 15, 141, 1, 0)
	checkCall(t, p, 15, 141, 2, 0)
	checkCall(t, p, 0, 140, 1, 0, 11)
	if p.Nice != 11 || q.Nice != 11 {
		t.Fatal("group priority change missed a thread")
	}
	q.Group = p.Group
	checkCall(t, q, 0, 173)
	r := ipcPeer(q)
	checkCall(t, r, int64(p.Group), 173)
}

func TestTaskClockAndSignalABI(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -1, 170, 0, 0)
	checkCall(t, p, -1, 97, cloneUTS)
	checkCall(t, p, -1, 161, 1, 65)
	checkCall(t, p, -1, 162, 1, 65)
	checkCall(t, p, -14, 134, 65, 1, 0, 8)
	checkCall(t, p, -14, 132, 1, 0)
	p.words(0x1000, 0x1000, 4, 8192)
	checkCall(t, p, -22, 132, 0x1000, 0)
	p.words(0x1000, 0x1000, 0, 1)
	checkCall(t, p, -12, 132, 0x1000, 0)
	p.Put64(0x1010, 8192)
	checkCall(t, p, 0, 132, 0x1000, 0)
	p.X[31] = 0x2000
	checkCall(t, p, -1, 132, 0x1000, 0)
	checkCall(t, p, 0, 132, 0, 0x1100)
	if p.Uint64(0x1108) != 1 {
		t.Fatal("sigaltstack did not report SS_ONSTACK")
	}
	checkCall(t, p, -95, 115, 4, 0, 0)
	checkCall(t, p, -22, 115, 42, 0, 0)
	checkCall(t, p, -14, 169, 0, 1)
	checkCall(t, p, -14, 170, 0, 1)
	p.Put64(0x1100, ^uint64(0))
	checkCall(t, p, 0, 169, 0, 0x1100)
	if p.Uint64(0x1100) != 0 {
		t.Fatal("timezone not copied")
	}
	p.Mask, p.Pending = 0x7f, 0x55
	p.Put64(0x1100, ^uint64(0))
	checkCall(t, p, -22, 136, 0, 9)
	checkCall(t, p, 0, 136, 0, 0)
	checkCall(t, p, 0, 136, 0x1100, 1)
	if p.Uint64(0x1100) != 0xffffffffffffff55 {
		t.Fatal("rt_sigpending overwrote beyond requested size")
	}

	p.Put32(0x120c, 1) // SIGEV_NONE
	checkCall(t, p, 0, 107, 1, 0x1200, 0x1300)
	id := p.Uint64(0x1300)
	p.words(0x1400, 3, 0, 3600, 0)
	checkCall(t, p, 0, 110, id, 2, 0x1400)
	p.Put64(0x1410, 0)
	checkCall(t, p, 0, 110, id, 0, 0x1400)
	checkCall(t, p, 0, 108, id, 0x1500)
	if p.Uint64(0x1500) != 0 || p.Uint64(0x1510) == 0 {
		t.Fatal("SIGEV_NONE disarm must clear interval but retain hrtimer expiry")
	}
	checkCall(t, p, -22, 110, id, 0, 0)
	checkCall(t, p, 0, 111, id)
	checkCall(t, p, -14, 110, id, 0, 1)
}
