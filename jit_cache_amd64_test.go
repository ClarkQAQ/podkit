package podkit_test

import (
	"testing"

	"github.com/ClarkQAQ/podkit"
)

func TestJITCacheAcrossVMs(t *testing.T) {
	cfg := podkit.Config{JITCacheDir: t.TempDir(), MemoryMiB: 128}
	for _, warm := range []bool{false, true} {
		vm := open(t, cfg)
		before := vm.Stats()
		if (before.Compiled != 0) != warm || before.Blocks != 0 || before.Native != 0 || before.Interpreted != 0 {
			t.Fatalf("warm=%t startup stats %+v", warm, before)
		}
		for _, s := range []string{"first", "second"} {
			r := shell(t, vm, "echo "+s+" | cat")
			if r.ExitCode != 0 || string(r.Stdout) != s+"\n" {
				t.Fatalf("warm=%t result %+v", warm, r)
			}
		}
		if vm.Stats().Native == 0 {
			t.Fatal("expected native execution")
		}
		if err := vm.Close(); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Interpret = true
	vm := open(t, cfg)
	if vm.Stats().Compiled != 0 {
		t.Fatal("interpreter loaded a JIT profile")
	}
}
