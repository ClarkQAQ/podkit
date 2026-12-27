package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/color"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestFFmpegTranscode(t *testing.T) {
	const script = `cd "$(mktemp -d)"
ffmpeg -v error -f lavfi -i testsrc2=size=160x90:rate=10 -f lavfi -i sine=sample_rate=44100 -t 1 input.mp4
ffmpeg -i input.mp4 output.mp4
ffprobe -v error -count_frames -show_entries stream=codec_name,width,height,nb_read_frames -of csv=p=0 output.mp4`
	out := runAlpineTool(t, "PODKIT_TEST_FFMPEG_DISK", "--", "sh", "-ec", script)
	var audioFrames int
	if _, err := fmt.Sscanf(string(out), "h264,160,90,10\naac,%d", &audioFrames); err != nil || audioFrames < 1 {
		t.Fatalf("expected ten H.264 frames and AAC audio, ffprobe reported %q", out)
	}
}

func TestPlaywrightChromium(t *testing.T) {
	args := []string{"--mount", "testdata:/tests:ro"}
	if core := os.Getenv("PODKIT_TEST_PLAYWRIGHT_CORE"); core != "" {
		args = append(args, "--mount", core+":/node_modules/playwright-core:ro")
	}
	args = append(args, "--", "node", "/tests/playwright.cjs")
	out := runAlpineTool(t, "PODKIT_TEST_PLAYWRIGHT_DISK", args...)
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 320 || b.Dy() != 180 {
		t.Fatalf("screenshot bounds %v, want 320x180", b)
	}
	if got := color.RGBAModel.Convert(img.At(160, 90)); got != (color.RGBA{0x22, 0x77, 0x99, 0xff}) {
		t.Fatalf("screenshot center pixel %v, want #227799", got)
	}
	if got := color.RGBAModel.Convert(img.At(10, 10)); got != (color.RGBA{0xff, 0xee, 0xdd, 0xff}) {
		t.Fatalf("screenshot background pixel %v, want #ffeedd", got)
	}
}

func runAlpineTool(t *testing.T, variable string, args ...string) []byte {
	t.Helper()
	disk := os.Getenv(variable)
	if disk == "" {
		t.Skipf("set %s to a prepared Alpine arm64 data disk", variable)
	}
	root, err := testguest.Path()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	src, err := os.Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.Create(filepath.Join(home, "tools.ugfs"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	flags := []string{"podkit", "--home", home, "--rootfs", root, "--platform", "arm64",
		"--data", "tools.ugfs", "--memory", "2048", "--cpus", "2", "--network", "off"}
	cmd := exec.CommandContext(ctx, exe, append(flags, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("guest: %v\n%s", errors.Join(ctx.Err(), err), stderr.String())
	}
	return out
}
