package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestBuildCommand(t *testing.T) {
	cwd := t.TempDir()
	home := storage.Home(filepath.Join(cwd, "home"))
	base := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Entrypoint":["false"]}}`)
	recipe := "FROM " + base + ` AS app
ARG PODKIT_BUILD_MESSAGE
RUN echo "$PODKIT_BUILD_MESSAGE" > /result
ENTRYPOINT ["cat"]
CMD ["/result"]
FROM scratch
RUN false
`
	t.Setenv("PODKIT_BUILD_MESSAGE", "hello")
	if err := os.WriteFile(filepath.Join(cwd, "recipe"), []byte(recipe), 0644); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, cached := range []bool{false, true} {
		cmd := exec.CommandContext(t.Context(), exe, "podkit", "--home", "home", "build", "-f", "recipe",
			"--target", "app", "--platform", "linux/arm64", "--build-arg", "PODKIT_BUILD_MESSAGE", "-t", "local/one", "--tag", "local/two", ".")
		cmd.Dir = cwd
		var progress bytes.Buffer
		cmd.Stderr = &progress
		out, err := cmd.Output()
		if err != nil || !strings.Contains(progress.String(), "[app 3/5] RUN") || strings.Contains(progress.String(), "CACHED") != cached {
			t.Fatalf("build: %v, stdout %q stderr %q", err, out, &progress)
		}
		for _, ref := range []string{"local/one", "local/two"} {
			img, err := oci.InspectImage(home, ref)
			if err != nil || string(out) != img.Digest+"\n" {
				t.Fatalf("inspect %s: %v, want %s", ref, err, out)
			}
		}
	}
	checkCLI(t, cwd, 0, "", "builder", "prune", "--home", "home")
	checkCLI(t, cwd, 0, "hello\n", "--home", "home", "run", "--network", "off", "--pull", "never", "--platform", "linux/arm64", "local/one")
	if _, err := os.Stat(home.Path("build/steps")); !os.IsNotExist(err) {
		t.Fatalf("cache still present: %v", err)
	}
}

func TestBuildCommandErrors(t *testing.T) {
	for _, args := range [][]string{
		{"build"}, {"build", "a", "b"}, {"build", "--platform", "linux/invalid", "."},
		{"build", "--build-arg", "=empty", "."}, {"builder", "unknown"}, {"builder", "prune", "bad"},
	} {
		if status, err := run(args); status != 2 || err == nil {
			t.Errorf("podkit %q: %v, %d", args, err, status)
		}
	}
}
