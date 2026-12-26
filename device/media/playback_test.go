package media

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/device/media/internal/audio"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

type softwareOutput struct {
	format  audio.Format
	samples []int16
	done    chan struct{}
}

func (o *softwareOutput) Write(_ context.Context, samples []int16) (int, error) {
	o.samples = append(o.samples, samples...)
	return len(samples), nil
}
func (o *softwareOutput) Stats() audio.Stats { return audio.Stats{} }
func (o *softwareOutput) Close() error       { close(o.done); return nil }

type softwareInput struct {
	format  audio.Format
	samples []int16
	done    chan struct{}
}

func (i *softwareInput) Read(ctx context.Context, buf []int16) (int, error) {
	if len(i.samples) == 0 {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	n := copy(buf, i.samples)
	i.samples = i.samples[n:]
	return n, nil
}
func (i *softwareInput) Close() error { close(i.done); return nil }

func TestALSAFromGuest(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) { testALSAFromGuest(t, arch) })
	}
}
func testALSAFromGuest(t *testing.T, arch string) {
	dir := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(dir, "alsa"), "testdata/alsa.go")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guest: %v: %s", err, b)
	}

	out := &softwareOutput{done: make(chan struct{})}
	in := &softwareInput{samples: []int16{1, -1, 42, 255, -32768, 32767, 123, 456}, done: make(chan struct{})}
	d := New(Config{Playback: true, Microphone: true})
	d.openInput = func(_ context.Context, cfg audio.Config) (audio.Input, error) {
		in.format = cfg.Format
		return in, nil
	}
	d.openOutput = func(cfg audio.Config) (audio.Output, error) {
		out.format = cfg.Format
		return out, nil
	}
	root := testguest.RootFSFor(t, arch)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	vm, err := podkit.Open(ctx, podkit.Config{
		Platform: "linux/" + arch, RootFS: root,
		Devices: []podkit.Device{d},
		Mounts:  []podkit.Mount{{HostPath: dir, GuestPath: "/fixture", ReadOnly: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	r, err := vm.Exec(ctx, podkit.Command{Path: "/fixture/alsa"}, nil)
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("guest ALSA: exit=%d error=%v stderr=%s", r.ExitCode, err, r.Stderr)
	}
	select {
	case <-out.done:
	case <-ctx.Done():
		t.Fatalf("PCM drain: %v", ctx.Err())
	}
	select {
	case <-in.done:
	case <-ctx.Done():
		t.Fatalf("PCM capture: %v", ctx.Err())
	}
	if in.format != out.format {
		t.Fatalf("capture %+v, playback %+v", in.format, out.format)
	}
	if err := d.LastError(); err != nil {
		t.Fatal(err)
	}
	if out.format.SampleRate != 44100 || out.format.Channels != 2 {
		t.Fatalf("negotiated format %+v", out.format)
	}
	want := []int16{-32768, 32767, -2, 3, 0, 1, 12345, -23456}
	if !slices.Equal(out.samples, want) {
		t.Fatalf("PCM samples %v, want %v", out.samples, want)
	}
}

func TestSnapshotKey(t *testing.T) {
	d := New(Config{Playback: true, OutputID: "a"})
	defer d.Close()
	key, err := d.SnapshotKey()
	if err != nil || key == "" {
		t.Fatal(key, err)
	}
	d.cfg.OnError = func(error) {}
	d.camProbed, d.soundProbed = true, true
	if k, err := d.SnapshotKey(); err != nil || k != key {
		t.Fatal(k, err)
	}
	for _, cfg := range []Config{{Playback: true, OutputID: "b"}, {Camera: true, OutputID: "a"}, {Microphone: true, OutputID: "a"}} {
		other := New(cfg)
		k, err := other.SnapshotKey()
		other.Close()
		if err != nil || k == key {
			t.Fatal(k, err)
		}
	}
	// A backend may still be opening when DRAIN drops the logical stream.
	release := make(chan struct{})
	out := &softwareOutput{done: make(chan struct{})}
	d.openOutput = func(audio.Config) (audio.Output, error) {
		<-release
		return out, nil
	}
	d.configure(playback, soundFormat{44100, 2, 2})
	d.startSound(playback)
	d.stopSound(playback, true)
	_, pending := d.SnapshotKey()
	close(release)
	d.wg.Wait()
	if pending == nil {
		t.Fatal("accepted draining playback")
	}
	if k, err := d.SnapshotKey(); err != nil || k != key {
		t.Fatal(k, err)
	}
}
