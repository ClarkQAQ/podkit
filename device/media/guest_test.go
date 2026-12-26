package media_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/device/media"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestGuestALSAPlayback(t *testing.T) {
	disk := os.Getenv("PODKIT_AUDIO_DISK")
	if disk == "" {
		t.Skip("set PODKIT_AUDIO_DISK to an Alpine data disk with FFmpeg on a host with audio output")
	}
	root := testguest.Open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	d := media.New(media.Config{Playback: true})
	vm, err := podkit.Open(ctx, podkit.Config{Platform: podkit.LinuxARM64, RootFS: root, DataFile: disk, Devices: []podkit.Device{d}})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	cmd := podkit.Command{Path: "/usr/bin/ffmpeg", User: "root", Args: []string{
		"-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo",
		"-t", "0.5", "-c:a", "pcm_s16le", "-f", "alsa", "hw:0,0",
	}}
	r, err := vm.Exec(ctx, cmd, nil)
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("guest ALSA: exit=%d error=%v stderr=%s", r.ExitCode, err, r.Stderr)
	}
	if err := d.LastError(); err != nil {
		t.Fatal(err)
	}
}
