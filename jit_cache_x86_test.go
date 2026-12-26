package podkit_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestJITCacheAMD64Guest(t *testing.T) {
	dir := t.TempDir()
	cfg := podkit.Config{Platform: podkit.LinuxAMD64, CPUs: 1, JITCacheDir: dir}
	run := func(cfg podkit.Config, warm bool) {
		t.Helper()
		cfg.RootFS = testguest.RootFSFor(t, cfg.Platform)
		vm, err := podkit.Open(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer vm.Close()
		before := vm.Stats()
		if (before.Compiled != 0) != warm || before.Blocks != 0 || before.Native != 0 || before.Interpreted != 0 {
			t.Fatalf("warm=%t startup stats %+v", warm, before)
		}
		r := shell(t, vm, "echo $(uname -m) | cat")
		if r.ExitCode != 0 || string(r.Stdout) != "x86_64\n" {
			t.Fatalf("warm=%t result %+v", warm, r)
		}
		if (vm.Stats().Native == 0) != cfg.Interpret {
			t.Fatalf("unexpected execution mode %+v", vm.Stats())
		}
		if err := vm.Close(); err != nil {
			t.Fatal(err)
		}
	}
	run(cfg, false)
	run(cfg, true)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("cache files %v: %v", files, err)
	}
	cfg.RootFS = bytes.NewReader([]byte("invalid"))
	if vm, err := podkit.Open(t.Context(), cfg); err == nil {
		vm.Close()
		t.Fatal("loaded invalid rootfs")
	}
	cfg.Interpret = true
	run(cfg, false)
	cfg.Interpret = false
	cfg.CPUs = 2
	run(cfg, false)
	cfg.CPUs = 1
	run(cfg, true)
	if err := os.WriteFile(filepath.Join(dir, files[0].Name()), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	run(cfg, false)
	run(cfg, true)
	cfg.JITCacheDir = ""
	run(cfg, false)
}
