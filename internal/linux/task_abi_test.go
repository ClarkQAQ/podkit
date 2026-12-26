package linux

import "testing"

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
