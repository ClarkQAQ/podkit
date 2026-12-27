package oci

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestContainerManagement(t *testing.T) {
	r := newPullRegistry(t)
	a := r.alpineImage(t, "A")
	r.tag(a)
	home := storage.Home(t.TempDir())
	opts := Options{Home: home, Name: "demo", Args: []string{"echo saved >marker"}}
	vm, cmd, err := Open(t.Context(), r.ref.Name(), opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	requests := r.requests.Load()
	c, err := InspectContainer(home, "demo")
	if err != nil || c.Name != "demo" || c.Reference != r.ref.Name() || c.Digest != a.Digest.String() ||
		c.Dir != home.Path("containers/demo") || c.Created.IsZero() || !c.Running || c.Size == 0 {
		t.Fatalf("open container: %+v, %v", c, err)
	}
	running, err := ListContainersWithOptions(home, ContainerListOptions{RunningOnly: true, Platform: c.Platform})
	if err != nil || len(running) != 1 || running[0] != c {
		t.Fatalf("running container list: %+v, %v", running, err)
	}
	status, err := ContainerStatus(home, "demo")
	c.Size = 0
	if err != nil || status != c {
		t.Fatalf("running status: %+v, %v", status, err)
	}
	if err := RemoveContainer(home, "demo"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("removed an active disk: %v", err)
	}
	if err := RenameContainer(home, "demo", "renamed"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("renamed an active disk: %v", err)
	}
	if result, err := vm.Exec(t.Context(), cmd, nil); err != nil || result.ExitCode != 0 {
		t.Fatalf("write marker: %+v %v", result, err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	if list, err := ListContainersWithOptions(home, ContainerListOptions{RunningOnly: true}); err != nil || len(list) != 0 {
		t.Fatalf("running list after stop: %+v, %v", list, err)
	}
	if err := RenameContainer(home, "demo", "renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectContainer(home, "demo"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old name: %v", err)
	}
	all, err := ListContainers(home)
	if err != nil || len(all) != 1 || all[0].Name != "renamed" || all[0].Running ||
		all[0].Digest != c.Digest || !all[0].Created.Equal(c.Created) {
		t.Fatalf("stopped container: %+v %v", all, err)
	}
	opts.Name, opts.Pull, opts.Args = "renamed", PullNever, []string{"cat marker"}
	vm, cmd, err = Open(t.Context(), "", opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	result, err := vm.Exec(t.Context(), cmd, nil)
	if err != nil || result.ExitCode != 0 || string(result.Stdout) != "saved\n" {
		t.Fatalf("read marker after rename: %+v %v", result, err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveContainer(home, "renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(all[0].Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("container data survived removal: %v", err)
	}
	if _, err := cachedImage(home.Path("oci"), c.Digest); err != nil || requests != r.requests.Load() {
		t.Fatalf("container changes affected the registry or image cache: %v", err)
	}
}

func TestContainerDiscovery(t *testing.T) {
	home := storage.Home(filepath.Join(t.TempDir(), "state"))
	if list, err := ListContainers(home); err != nil || len(list) != 0 {
		t.Fatalf("empty store: %v %v", list, err)
	}
	if _, err := os.Stat(string(home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("listing created a store: %v", err)
	}
	for name, platform := range map[string]string{"zulu": "linux/arm64", "alpha": "linux/amd64"} {
		b := binding{Version: bindingVersion, Platform: platform, Reference: "alpine:3.22", Digest: "sha256:" + strings.Repeat("a", 64)}
		if err := createContainer(home.Path("containers/"+name), b); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := home.Path("containers/other")
	if err := os.Mkdir(unrelated, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home.Path("containers/zulu/test.extent"), []byte("extent"), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := ListContainers(home)
	if err != nil || len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "zulu" ||
		list[0].Reference != "index.docker.io/library/alpine:3.22" || list[1].Size != 6 {
		t.Fatalf("container store: %+v %v", list, err)
	}
	filtered, err := ListContainersWithOptions(home, ContainerListOptions{Platform: "arm64"})
	if err != nil || len(filtered) != 1 || filtered[0] != list[1] {
		t.Fatalf("platform filter: %+v %v", filtered, err)
	}
	list[1].Size = 0
	filtered, err = ListContainersWithOptions(home, ContainerListOptions{Platform: "arm64", SkipSize: true})
	if err != nil || len(filtered) != 1 || filtered[0] != list[1] {
		t.Fatalf("platform status: %+v %v", filtered, err)
	}
	statuses, err := ListContainerStatuses(home)
	if err != nil || len(statuses) != 2 || statuses[0] != list[0] || statuses[1] != list[1] {
		t.Fatalf("container statuses: %+v %v", statuses, err)
	}
	for _, path := range []string{"oci/.store.lock", "containers/alpha/root.ugfs.uglock"} {
		if _, err := os.Stat(home.Path(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s: %v", path, err)
		}
	}
	for _, name := range []string{"", ".", "..", "other", "../containers/alpha", "alpha/.."} {
		if err := RemoveContainer(home, name); err == nil {
			t.Fatalf("deleted %q", name)
		}
	}
	if err := RenameContainer(home, "alpha", "other"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote unrelated directory: %v", err)
	}
	if err := RenameContainer(home, "alpha", "../escape"); err == nil {
		t.Fatal("accepted a path as a container name")
	}
	if err := os.WriteFile(filepath.Join(unrelated, "image.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveContainer(home, "other"); err == nil {
		t.Fatal("removed directory with invalid binding")
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal(err)
	}
}

func TestContainerBindingVersion(t *testing.T) {
	for _, b := range []binding{
		{},
		{Version: bindingVersion},
		{Version: bindingVersion, Platform: "unknown"},
		{Version: bindingVersion + 1, Platform: "linux/arm64"},
	} {
		b.Reference = "alpine:3.22"
		b.Digest = "sha256:" + strings.Repeat("a", 64)
		home := storage.Home(t.TempDir())
		if err := createContainer(home.Path("containers/dev"), b); err != nil {
			t.Fatal(err)
		}
		if _, err := InspectContainer(home, "dev"); err == nil {
			t.Fatalf("accepted incompatible binding: %+v", b)
		}
		if _, _, err := Open(t.Context(), "", Options{Home: home, Name: "dev", Pull: PullNever}, podkit.Config{}); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("opened incompatible binding: %+v, %v", b, err)
		}
	}
}

func BenchmarkContainerStatus(b *testing.B) {
	home := storage.Home(b.TempDir())
	dir := home.Path("containers/test")
	meta := binding{Version: bindingVersion, Platform: "linux/arm64", Reference: "alpine:3.22", Digest: "sha256:" + strings.Repeat("a", 64)}
	if err := createContainer(dir, meta); err != nil {
		b.Fatal(err)
	}
	for i := range 1000 {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)+".extent"), nil, 0600); err != nil {
			b.Fatal(err)
		}
	}
	for _, size := range []bool{false, true} {
		b.Run("size="+strconv.FormatBool(size), func(b *testing.B) {
			for b.Loop() {
				if _, err := inspectContainer(home, "test", size); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	for name, opts := range map[string]ContainerListOptions{
		"stopped":       {RunningOnly: true},
		"otherPlatform": {Platform: "amd64"},
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if list, err := ListContainersWithOptions(home, opts); err != nil || len(list) != 0 {
					b.Fatal(list, err)
				}
			}
		})
	}
}
