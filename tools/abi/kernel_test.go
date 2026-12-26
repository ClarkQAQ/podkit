package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLinuxOptions(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		opts options
		want string
	}{
		{options{appendArgs: "quiet"}, "-append requires -kernel-dir"},
		{options{kernelDir: dir}, "-kernel-dir requires -compare"},
		{options{kernelDir: dir, reference: dir, out: dir, arch: "both"}, "overwrite guest"},
		{options{bpfDisabled: 3}, "-unprivileged-bpf-disabled"},
		{options{bpfDisabled: 1, reference: dir}, "-unprivileged-bpf-disabled"},
	} {
		if err := tc.opts.run(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got %v, want %q", tc.opts, err, tc.want)
		}
	}
}

func TestInitramfs(t *testing.T) {
	b := initramfs([]byte("init!"), []byte("probe\x00"))
	want := map[string]string{
		"dev": "", "proc": "", "sys": "", "tmp": "", "dev/console": "", "dev/null": "",
		"init": "init!", "probe": "probe\x00", "TRAILER!!!": "",
	}
	for len(b) != 0 {
		if len(b) < 110 || string(b[:6]) != "070701" {
			t.Fatal("invalid newc header")
		}
		field := func(i int) int {
			v, err := strconv.ParseUint(string(b[6+8*i:14+8*i]), 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			return int(v)
		}
		end := 110 + field(11)
		if b[end-1] != 0 {
			t.Fatal("non-terminated path")
		}
		name := string(b[110 : end-1])
		start := (end + 3) &^ 3
		end = start + field(6)
		if data, ok := want[name]; !ok || string(b[start:end]) != data {
			t.Fatalf("unexpected entry or contents: %s", name)
		}
		delete(want, name)
		b = b[(end+3)&^3:]
	}
	if len(want) != 0 {
		t.Fatalf("missing entries: %v", want)
	}
}

func TestKernelCommand(t *testing.T) {
	opts := options{kernelDir: "test kernels", appendArgs: "quiet loglevel=3"}
	for arch, name := range map[string]string{"amd64": "vmlinuz", "arm64": "Image"} {
		args := opts.qemu(t.Context(), arch, "initramfs").Args
		i := slices.Index(args, "-kernel")
		if i < 0 || args[i+1] != filepath.Join(opts.kernelDir, arch, name) {
			t.Fatal(args)
		}
		i = slices.Index(args, "-append")
		if i < 0 || !strings.HasSuffix(args[i+1], " "+opts.appendArgs) {
			t.Fatal(args)
		}
	}
}

func TestLinuxReport(t *testing.T) {
	probe := []byte("probe")
	r := sample("linux")
	r.ProbeSHA256 = fmt.Sprintf("%x", sha256.Sum256(probe))
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	log := "boot\r\nPODKIT-START\r\n" + string(raw) + "\r\n\r\nPODKIT-END\r\n"
	if _, err := linuxReport([]byte(log), probe, "amd64"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		string(raw),
		strings.Replace(log, "PODKIT-END", "", 1),
		strings.Replace(log, `"linux"`, `"podkit-jit"`, 1),
		strings.Replace(log, "linux/amd64", "linux/arm64", 1),
		strings.Replace(log, r.ProbeSHA256, strings.Repeat("0", 64), 1),
	} {
		if _, err := linuxReport([]byte(invalid), probe, "amd64"); err == nil {
			t.Fatal("invalid console output accepted")
		}
	}
}

func TestMountProfileCollection(t *testing.T) {
	opts := options{}
	for _, enabled := range []bool{false, true} {
		opts.mountProfile = enabled
		args := opts.qemu(t.Context(), "amd64", "initrd").Args
		arg := "PODKIT_ABI_MOUNT_CAPS=" + strconv.FormatUint(mountCaps, 10)
		if slices.Contains(strings.Fields(args[slices.Index(args, "-append")+1]), arg) != enabled {
			t.Fatalf("mount profile enabled=%t: %v", enabled, args)
		}
	}
	extra := fmt.Sprintf(`{"context.mounts.effective":{"value":"%d"},"sys.mount.ok.tmpfs":{"errno":0}}`, mountCaps)
	log := []byte("boot\r\nPODKIT-START\r\n{}\r\nPODKIT-END\r\nPODKIT-MOUNTS-START\r\n" + extra + "\r\nPODKIT-MOUNTS-END\r\n")
	data, err := probeOutput(log, "PODKIT-MOUNTS")
	if err != nil || string(data) != extra {
		t.Fatal(string(data), err)
	}
	r := sample("linux")
	if err := mergeMountChecks(r, data); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Checks["sys.mount.ok.tmpfs"]; !ok {
		t.Fatal("missing privileged mount result")
	}
	if err := mergeMountChecks(r, data); err == nil {
		t.Fatal("duplicate observation accepted")
	}
	if err := mergeMountChecks(sample("linux"), []byte(`{"context.mounts.effective":{"value":"0"}}`)); err == nil {
		t.Fatal("capability mismatch accepted")
	}
	if _, err := probeOutput(log[:len(log)-4], "PODKIT-MOUNTS"); err == nil {
		t.Fatal("truncated mount output accepted")
	}
}

func TestStandaloneMountProfileRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	code, err := buildLinux(ctx, "arm64", "probe", filepath.Join(t.TempDir(), "probe"))
	if err != nil {
		t.Fatal(err)
	}
	// Exercise even a fully capable process. A direct invocation lacks the
	// launcher's private root marker and must stop before any test suite.
	_, err = (options{}).runGuest(ctx, "arm64", code, "mount-profile", mountCaps)
	if err == nil || !strings.Contains(err.Error(), "requires an isolated ABI runner") {
		t.Fatalf("standalone mount profile result: %v", err)
	}
}
