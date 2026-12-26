package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestManageCache(t *testing.T) {
	cwd := t.TempDir()
	home := storage.Home(filepath.Join(cwd, "home"))
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["/bin/sh"]}}`)
	const id = "aaaaaaaaaaaa"
	digest := strings.TrimPrefix(ref, "alpine@")
	var list listOptions
	var table strings.Builder
	if err := list.printImages(&table, home); err != nil || !strings.Contains(table.String(), "<none>\t<none>\t"+id+"\t") {
		t.Fatalf("cached images: %q (%v)", table.String(), err)
	}
	checkCLI(t, cwd, 0, id+"\n", "images", "--home", "home", "-q")
	checkCLI(t, cwd, 0, digest+"\n", "--home", "home", "image", "ls", "--no-trunc", "--quiet")
	img, err := oci.InspectImage(home, id)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(img, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, string(data)+"\n", "inspect", "--home", "home", id)

	vm, _, err := oci.Open(t.Context(), ref, oci.Options{Home: home, Name: "dev", Pull: oci.PullNever}, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	checkCLI(t, cwd, 0, "dev\n", "ps", "--home", "home", "-q")
	table.Reset()
	if err := list.printContainers(&table, home); err != nil || !strings.Contains(table.String(), "dev\talpine\t"+id+"\trunning\t") {
		t.Fatalf("running containers: %q (%v)", table.String(), err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, "", "ps", "--home", "home", "-q")
	checkCLI(t, cwd, 0, "", "rename", "--home", "home", "dev", "test")
	checkCLI(t, cwd, 0, "test\n", "container", "ls", "--home", "home", "-aq")
	c, err := oci.InspectContainer(home, "test")
	if err != nil || c.Running || c.Digest != digest {
		t.Fatalf("renamed container %+v (%v)", c, err)
	}
	data, err = json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, string(data)+"\n", "inspect", "--home", "home", "test")
	if code, err := manage("rmi", []string{"--home", string(home), id}); code != 1 || err == nil {
		t.Fatalf("removed pinned image: exit %d, err %v", code, err)
	}
	if code, err := manage("rm", []string{"--home", string(home), "missing", "test"}); code != 1 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("multi-remove: exit %d, err %v", code, err)
	}
	checkCLI(t, cwd, 0, "Deleted: "+digest+"\n", "image", "rm", "--home", "home", id)
	if images, err := oci.ListImages(home); err != nil || len(images) != 0 {
		t.Fatalf("removed images: %+v (%v)", images, err)
	}
}

func TestManageUsage(t *testing.T) {
	for action, args := range map[string][]string{
		"images": {"extra"}, "ps": {"extra"}, "rmi": nil, "rm": nil, "rename": {"one"},
		"image-inspect": nil, "container-inspect": {"one", "two"}, "inspect": nil,
	} {
		if code, err := manage(action, args); code != 2 || err == nil {
			t.Errorf("%s %q: exit %d, err %v", action, args, code, err)
		}
	}
}
