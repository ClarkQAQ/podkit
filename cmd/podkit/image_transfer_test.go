package main

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestImageTransferFile(t *testing.T) {
	cwd := t.TempDir()
	ref := cacheAlpine(t, filepath.Join(cwd, "src"), `{"os":"linux","architecture":"arm64","config":{"Cmd":["/bin/echo","offline"]}}`)
	digest := strings.TrimPrefix(ref, "alpine@")
	checkCLI(t, cwd, 0, digest+"\n", "--home", "src", "image", "pull", "--pull", "never", ref)
	checkCLI(t, cwd, 0, "", "save", "--home", "src", "-o", "image.tar", "--pull", "never", "aaaaaaaaaaaa")
	checkCLI(t, cwd, 0, "offline\n", "--home", "nocache", "--image", "image.tar", "--network", "off")
	checkCLI(t, cwd, 0, "override\n", "--home", "nocache", "--image", "image.tar", "--network", "off", "--", "/bin/echo", "override")
	if _, err := os.Stat(filepath.Join(cwd, "nocache", "oci")); !os.IsNotExist(err) {
		t.Fatalf("--image accessed the store: %v", err)
	}
	checkCLI(t, cwd, 0, digest+" local/app:v1\n", "image", "import", "--home", "dst", "image.tar", "local/app:v1")
	checkCLI(t, cwd, 0, "offline\n", "run", "--home", "dst", "--pull", "never", "--network", "off", "local/app:v1")
}

func TestImageSourceSelection(t *testing.T) {
	checkCLI(t, t.TempDir(), 0, usageText+"\n")
	for _, args := range [][]string{
		{"--network", "off"}, {"--", "sh"},
		{"--image", "a", "--rootfs", "b"},
		{"--image", "a", "--restore", "b"},
		{"--rootfs", "a", "--restore", "b"},
	} {
		code, err := run(args)
		if code != 2 || err == nil || !strings.Contains(err.Error(), "--image") {
			t.Errorf("podkit %q: exit %d, err %v", args, code, err)
		}
	}
}

func TestImageTransferStreams(t *testing.T) {
	cwd := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pipe := func(in []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"podkit"}, args...)...)
		cmd.Dir = cwd
		cmd.Stdin = bytes.NewReader(in)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("podkit %q: %v, stderr %q", args, err, stderr.String())
		}
		return out
	}
	var root bytes.Buffer
	tw := tar.NewWriter(&root)
	if err := tw.WriteHeader(&tar.Header{Name: "marker", Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	const tag = "127.0.0.1:1/app:v1"
	out := pipe(root.Bytes(), "import", "--home", "src", "-", tag)
	img, err := oci.InspectImage(storage.Home(filepath.Join(cwd, "src")), tag)
	if err != nil {
		t.Fatal(err)
	}
	want := img.Digest + " " + tag + "\n"
	if string(out) != want {
		t.Fatalf("import: got %q, want %q", out, want)
	}
	checkCLI(t, cwd, 0, img.Digest+"\n", "pull", "--home=src", tag)
	archive := pipe(nil, "--home=src", "image", "save", tag)
	if got := string(pipe(archive, "load", "--home", "dst")); got != want {
		t.Fatalf("load: got %q, want %q", got, want)
	}
	checkCLI(t, cwd, 0, "", "save", "--home", "dst", "--output", "app.tar", "--pull=never", tag)
	checkCLI(t, cwd, 0, want, "--home", "third", "image", "load", "-i", "app.tar")
}

func TestImageTransferFailure(t *testing.T) {
	for _, args := range [][]string{
		{"pull"}, {"pull", "--pull", "bad", "alpine"}, {"save", "one", "two"},
		{"image", "import"}, {"import", "-", "one", "two"}, {"load", "extra"},
	} {
		if code, err := run(args); code != 2 || err == nil {
			t.Errorf("podkit %q: exit %d, err %v", args, code, err)
		}
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "archive.tar")
	if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	code, err := run([]string{"save", "--home", t.TempDir(), "--pull", "never", "-o", file, "missing"})
	if code != 1 || err == nil {
		t.Fatalf("missing image: exit %d, err %v", code, err)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "old" {
		t.Fatalf("overwrote previous archive: %q (%v)", got, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("temporary files left behind: %v (%v)", files, err)
	}
}
