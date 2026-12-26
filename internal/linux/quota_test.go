package linux

import "testing"

func quotaTask(t *testing.T, options string) *task {
	t.Helper()
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysAdmin
	for i, s := range []string{"tmpfs", "/tmp", options, "/tmp/file", "/tmp/new"} {
		p.Write(0x1000+uint64(i)*0x100, []byte(s+"\x00"))
	}
	checkCall(t, p, 0, 40, 0x1000, 0x1100, 0x1000, 0, 0x1200)
	checkCall(t, p, 0, 56, atCWD, 0x1100, 0)
	return p
}

func TestQuotaControls(t *testing.T) {
	p := quotaTask(t, "usrquota")
	const buf = 0x1500
	for _, cmd := range []uint64{0x80000500, 0x80000600, 0x80000700, 0x80000800, 0x80000900} {
		checkCall(t, p, -14, 443, 0, cmd)
	}
	checkCall(t, p, -22, 443, 0, 0x80000201)
	checkCall(t, p, -17, 443, 0, 0x80000301)
	checkCall(t, p, -3, 443, 0, 0x80000701, 0, buf)
	checkCall(t, p, -14, 443, 0, 0x80000601)
	checkCall(t, p, -14, 443, 0, 0x80000801)
	checkCall(t, p, -22, 443, 0, 0x8000ff01)
	checkCall(t, p, -2, 443, 0, 0x80000900, 1, buf)
	p.words(buf, 60, 120, 3<<32)
	checkCall(t, p, 0, 443, 0, 0x80000600, 0, buf)
	p.words(buf, 0, 0, 8<<32)
	checkCall(t, p, -22, 443, 0, 0x80000600, 0, buf)
	checkCall(t, p, 0, 443, 0, 0x80000500, 0, buf)
	if p.Uint64(buf) != 60 || p.Uint64(buf+8) != 120 || p.Uint64(buf+16) != 7<<32|1<<16 {
		t.Fatal("grace periods or system-file flag changed")
	}
	p.words(buf, 8, 4, 0, 5, 4, 0, 0, 0, 5)
	checkCall(t, p, 0, 443, 0, 0x80000800, 1357, buf)
	checkCall(t, p, 0, 443, 0, 0x80000900, 1, buf)
	if p.Uint64(buf) != 8 || p.Uint64(buf+24) != 5 || p.Uint64(buf+64) != 1357<<32|63 {
		t.Fatal("wrong next account")
	}
	p.words(buf, 1<<53, 0, 0, 0, 0, 0, 0, 0, 1)
	checkCall(t, p, -34, 443, 0, 0x80000800, 0, buf)
	checkCall(t, p, -22, 443, 0, 0x80000800, 0xffffffff, buf)
	p.EffectiveCaps = 0
	for _, cmd := range []uint64{0x80000200, 0x80000300, 0x80000600, 0x80000800, 0x80000900} {
		checkCall(t, p, -1, 443, 0, cmd, 0, buf)
	}
	checkCall(t, p, -1, 443, 0, 0x80000700, 1357, buf)
	checkCall(t, p, 0, 443, 0, 0x80000700, 0, buf)
}

func TestQuotaAdmission(t *testing.T) {
	p := quotaTask(t, "quota,usrquota_block_hardlimit=4k,grpquota_inode_hardlimit=2")
	checkCall(t, p, 1, 56, atCWD, 0x1300, 0x42, 0600)
	checkCall(t, p, -122, 34, atCWD, 0x1400, 0700)
	checkCall(t, p, 4096, 68, 1, 0x2000, 8192, 0)
	checkCall(t, p, -122, 68, 1, 0x2000, 1, 4096)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 4095)
	checkCall(t, p, 0, 46, 1, 65536)
	checkCall(t, p, -122, 47, 1, 1, 4096, 4096)
	checkCall(t, p, 0, 47, 1, 3, 0, 4096)
	checkCall(t, p, 0, 47, 1, 1, 4096, 4096)
	checkCall(t, p, 0, 443, 0, 0x80000701, 0, 0x1500)
	if p.Uint64(0x1510) != 4096 || p.Uint64(0x1518) != 2 || p.Uint64(0x1528) != 2 {
		t.Fatal("group usage did not match page and inode charges")
	}
	p.EffectiveCaps |= 1 << capSysResource
	checkCall(t, p, 0, 34, atCWD, 0x1400, 0700)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 0)
	p.EffectiveCaps &^= 1 << capSysResource
	checkCall(t, p, -122, 68, 1, 0x2000, 1, 8192)
	checkCall(t, p, 0, 443, 0, 0x80000300)
	checkCall(t, p, -17, 443, 0, 0x80000300)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 8192)
	checkCall(t, p, 0, 443, 0, 0x80000200)
	checkCall(t, p, -17, 443, 0, 0x80000200)
	checkCall(t, p, 0, 443, 0, 0x80000700, 0, 0x1500)
	if p.Uint64(0x1510) != 12288 || p.Uint64(0x1528) != 3 {
		t.Fatal("disabled enforcement must still account allocations")
	}
}

func TestQuotaSoftLimits(t *testing.T) {
	p := quotaTask(t, "usrquota")
	checkCall(t, p, 1, 56, atCWD, 0x1300, 0x42, 0600)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 0)
	p.words(0x1500, 0, 2, 0, 0, 1, 0, 0, 0, 5)
	checkCall(t, p, 0, 443, 0, 0x80000800, 0, 0x1500)
	checkCall(t, p, 0, 443, 0, 0x80000700, 0, 0x1500)
	if p.Uint64(0x1530) == 0 || p.Uint64(0x1538) == 0 {
		t.Fatal("missing expiration on over-limit usage")
	}
	p.words(0x1530, ^uint64(0), ^uint64(0), 48)
	checkCall(t, p, 0, 443, 0, 0x80000800, 0, 0x1500)
	checkCall(t, p, -122, 34, atCWD, 0x1400, 0700)
	checkCall(t, p, -122, 68, 1, 0x2000, 1, 4096)
	checkCall(t, p, 0, 46, 1, 0)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 4096)
	checkCall(t, p, 0, 443, 0, 0x80000700, 0, 0x1500)
	if p.Uint64(0x1530) == ^uint64(0) || p.Uint64(0x1538) != ^uint64(0) {
		t.Fatal("space and inode grace must reset independently")
	}
}

func TestQuotaGraceFollowsGuestTime(t *testing.T) {
	p := quotaTask(t, "usrquota")
	p.EffectiveCaps |= 1 << capSysTime
	checkCall(t, p, 1, 56, atCWD, 0x1300, 0x42, 0600)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 0)
	p.words(0x1500, 0, 2, 0, 0, 1, 0, 0, 0, 5)
	checkCall(t, p, 0, 443, 0, 0x80000800, 0, 0x1500)
	checkCall(t, p, 0, 443, 0, 0x80000700, 0, 0x1500)
	expiry := p.Uint64(0x1530)
	p.words(0x1600, expiry+1, 0)
	checkCall(t, p, 0, 112, 0, 0x1600)
	checkCall(t, p, -122, 68, 1, 0x2000, 1, 4096)
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, -122, 34, atCWD, 0x1400, 0700)
	checkCall(t, p, -122, 68, 1, 0x2000, 1, 4096)
	p.words(0x1600, expiry-60, 0)
	checkCall(t, p, 0, 112, 0, 0x1600)
	checkCall(t, p, 0, 34, atCWD, 0x1400, 0700)
	checkCall(t, p, 1, 68, 1, 0x2000, 1, 4096)
}
