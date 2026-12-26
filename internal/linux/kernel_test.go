package linux

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestAlpine(t *testing.T) {
	for _, interp := range []bool{true, false} {
		name := "jit"
		if interp {
			name = "interpreter"
		}
		t.Run(name, func(t *testing.T) {
			opts := Options{Interpret: interp}
			if os.Getenv("TRACE") != "" {
				opts.Trace = os.Stderr
			}
			fs, err := vfs.Load(testguest.Open(t))
			if err != nil {
				t.Fatal(err)
			}
			k, err := New(t.Context(), fs, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			for _, tc := range []struct {
				path string
				args []string
				want string
				code int
				caps uint64
			}{
				{"/bin/cat", []string{"/etc/alpine-release"}, "3.24.4\n", 0, 0},
				{"uname", []string{"-m"}, "aarch64\n", 0, 0},
				{"sh", []string{"-c", "echo ok; echo err >&2; exit 7"}, "ok\n", 7, 0},
				{"sh", []string{"-c", "printf '123\\n321\\n' | sort -nr > /tmp/x && cat /tmp/x; uname -m"}, "321\n123\naarch64\n", 0, 0},
				{"sh", []string{"-c", "trap 'echo handled' USR1; kill -USR1 $$; echo done"}, "handled\ndone\n", 0, 0},
				{"sh", []string{"-c", "echo test | gzip | gzip -d"}, "test\n", 0, 0},
				{"sh", []string{"-c", "ulimit -n 128 && ulimit -n; mkfifo /tmp/pipe; echo ok >/tmp/pipe & cat /tmp/pipe; wait"}, "128\nok\n", 0, 0},
				{"sh", []string{"-c", "mkdir /tmp/ns; echo old >/tmp/ns/x; unshare -mu sh -ec 'hostname child; hostname; mount -t tmpfs tmpfs /tmp/ns; echo new >/tmp/ns/x; cat /tmp/ns/x'; hostname; cat /tmp/ns/x"}, "child\nnew\npodkit\nold\n", 0, 1 << capSysAdmin},
				{"sh", []string{"-c", "ping6 -c 3 -i 0.05 -W 1 ::1 | grep 'packets transmitted'"}, "3 packets transmitted, 3 packets received, 0% packet loss\n", 0, 0},
			} {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				p, e := k.Spawn(ctx, Command{Path: tc.path, Args: tc.args, Capabilities: tc.caps})
				if e != nil {
					cancel()
					t.Fatal(e)
				}
				p.Stdin.Close()
				exit, err := p.Wait()
				cancel()
				out, _ := io.ReadAll(p.Stdout)
				stderr, _ := io.ReadAll(p.Stderr)
				if err != nil || exit.ExitCode != tc.code || string(out) != tc.want || (tc.code == 7 && string(stderr) != "err\n") {
					t.Fatalf("%s %q: %+v err %v stdout %q stderr %q", tc.path, tc.args, exit, err, out, stderr)
				}
			}
			if stats := k.Stats(); (stats.Native == 0) != interp {
				t.Fatalf("stats %+v", stats)
			}
		})
	}
}
