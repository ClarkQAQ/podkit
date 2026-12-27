package linux

import "testing"

func TestHostMountStatfs(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.SetRootFSSize(new(int64(4096))); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.MountWithSize(t.TempDir(), "/bind", false, new(int64(8192))); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.MountVolumeWithSize(t.TempDir(), "/volume", false, true, new(int64(12288))); err != nil {
		t.Fatal(err)
	}
	for path, blocks := range map[string]uint64{"/bind": 2, "/volume": 3} {
		p.Write(0x1000, []byte(path+"\x00"))
		checkCall(t, p, 0, 43, 0x1000, 0x1100)
		if p.Uint64(0x1110) != blocks || p.Uint64(0x1118) != blocks {
			t.Fatalf("%s: wrong capacity on empty mount", path)
		}
		if err := p.FS.WriteFile(path+"/data", make([]byte, 4096), 0644); err != nil {
			t.Fatal(err)
		}
		p.Write(0x1000, []byte(path+"/data\x00"))
		checkCall(t, p, 0, 56, atCWD, 0x1000, 0)
		checkCall(t, p, 0, 44, 0, 0x1100)
		if p.Uint64(0x1110) != blocks || p.Uint64(0x1118) != blocks-1 {
			t.Fatalf("%s: fstatfs did not count written data", path)
		}
		checkCall(t, p, 0, 57, 0)
	}
}
