package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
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
