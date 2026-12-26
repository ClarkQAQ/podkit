package oci

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"
)

// This opt-in check uses the two redis:7-alpine variants from a local store.
// Keep registry downloads outside the test so its execution is fully offline.
func TestRedisPlatforms(t *testing.T) {
	home := storage.Home(os.Getenv("PODKIT_TEST_REDIS_HOME"))
	if home == "" {
		t.Skip("set PODKIT_TEST_REDIS_HOME to a store containing redis:7-alpine for both platforms")
	}
	for _, platform := range []string{podkit.LinuxARM64, podkit.LinuxAMD64} {
		t.Run(platform, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			opts := Options{Home: home, Platform: platform, Pull: PullNever, Args: []string{"redis-server", "--save", "", "--appendonly", "no", "--bind", "127.0.0.1"}}
			vm, cmd, err := Open(ctx, "redis:7-alpine", opts, podkit.Config{CPUs: 2})
			if err != nil {
				t.Fatal(err)
			}
			defer vm.Close()
			proc, err := vm.Spawn(ctx, cmd)
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			log := bufio.NewScanner(proc.Stdout)
			for {
				if !log.Scan() {
					exit, err := proc.Wait()
					_, stderr := proc.Output()
					t.Fatalf("Redis startup: %+v %v stderr %q", exit, err, stderr)
				}
				t.Log(log.Text())
				if strings.Contains(log.Text(), "Ready to accept connections") {
					break
				}
			}
			conn, err := vm.DialGuest(ctx, 6379)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			deadline, _ := ctx.Deadline()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			request := "PING\r\nSET guest " + platform + "\r\nGET guest\r\n"
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("+PONG\r\n+OK\r\n$%d\r\n%s\r\n", len(platform), platform)
			reply := make([]byte, len(want))
			if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != want {
				t.Fatalf("Redis reply %q, %v", reply, err)
			}
			if _, err := io.WriteString(conn, "SHUTDOWN NOSAVE\r\n"); err != nil {
				t.Fatal(err)
			}
			status, err := proc.Wait()
			if err != nil || status != (podkit.Exit{}) {
				out, stderr := proc.Output()
				t.Fatalf("Redis exit %+v, %v stdout %q stderr %q", status, err, out, stderr)
			}
		})
	}
}
