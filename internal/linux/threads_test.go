package linux

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestGuestThreads(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		testGuestThreads(t, arch)
	}
}

func testGuestThreads(t *testing.T, arch string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "threads")
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-ldflags=-s -w", "-o", path, "testdata/threads.go")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guest: %v %s", err, b)
	}
	code, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"jit", "interpreter"} {
		t.Run(mode+"/"+arch, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			fs := vfs.New()
			if err := fs.WriteFile("/threads", code, 0755); err != nil {
				t.Fatal(err)
			}
			opts := Options{Platform: "linux/" + arch, CPUs: 2, MemoryMiB: 128, Interpret: mode == "interpreter"}
			if os.Getenv("TRACE") != "" {
				opts.Trace = os.Stderr
			}
			k, err := New(ctx, fs, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			var processes [2]*Process
			for i := range processes {
				processes[i], err = k.Spawn(ctx, Command{Path: "/threads"})
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range processes {
				want := fmt.Sprintf("ready %d\n", p.PID)
				line := make([]byte, len(want))
				if _, err := io.ReadFull(p.Stdout, line); err != nil || string(line) != want {
					_, stderr := p.Output()
					t.Fatalf("pid %d ready %q: %v stderr %q", p.PID, line, err, stderr)
				}
			}
			// Wake a single process while the other still has a private futex waiter.
			for _, p := range processes {
				if _, err := io.WriteString(p.Stdin, "+"); err != nil {
					t.Fatal(err)
				}
				p.Stdin.Close()
				status, err := p.Wait()
				out, stderr := p.Output()
				if err != nil || status != (Exit{}) || string(out) != "200 200\n" || len(stderr) != 0 {
					t.Fatalf("pid %d exit %+v err %v stdout %q stderr %q", p.PID, status, err, out, stderr)
				}
			}
		})
	}
}
