package podkit_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/storage/snapshot"
)

func TestPlatformBinding(t *testing.T) {
	host := podkit.HostPlatform()
	other := podkit.LinuxAMD64
	if host == other {
		other = podkit.LinuxARM64
	}
	if _, err := podkit.ResolvePlatform("linux/386"); err == nil {
		t.Fatal("unexpected 32-bit guest support")
	}
	disk := filepath.Join(t.TempDir(), "layer.ugfs")
	cfg := podkit.Config{DataFile: disk, RootFS: testguest.RootFSFor(t, host)}
	v, err := podkit.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if v.Platform() != host {
		t.Fatalf("default %s, want %s", v.Platform(), host)
	}
	img, err := v.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	if err = img.Encode(&data); err != nil {
		t.Fatal(err)
	}
	data.Bytes()[8] = 1
	if _, err = snapshot.Decode(data.Bytes()); err == nil {
		t.Fatal("old snapshot accepted")
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RootFS = testguest.RootFSFor(t, host)
	cfg.Platform = other
	if bad, e := podkit.Open(t.Context(), cfg); e == nil {
		bad.Close()
		t.Fatal("different guest opened a bound disk")
	}
	after, err := os.ReadFile(disk)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("platform conflict changed the original layer")
	}
}
