package podkit_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func mustManaged(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestManagedFileOperations(t *testing.T) {
	ctx := t.Context()
	vm := open(t, podkit.Config{Volumes: []podkit.Volume{{Dir: t.TempDir(), GuestPath: "/vol"}}})
	f := vm.Files
	for _, base := range []string{"/tmp", "/vol"} {
		t.Run(base, func(t *testing.T) {
			old, dst := base+"/stage", base+"/dst"
			mustManaged(t, f.MkdirAll(ctx, dst+"/prev/subdir", 0755))
			mustManaged(t, f.WriteFile(ctx, old, []byte("abc"), 0600))
			mustManaged(t, f.Symlink(ctx, old, dst+"/link"))
			requireTarget, err := f.Readlink(ctx, dst+"/link")
			if err != nil || requireTarget != old {
				t.Fatalf("symlink: %q %v", requireTarget, err)
			}
			if err := f.Replace(ctx, old, dst, false); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("collision: %v", err)
			}
			mustManaged(t, f.Replace(ctx, old, dst, true))
			h, err := f.OpenFile(ctx, dst, os.O_RDWR, 0)
			mustManaged(t, err)
			_, err = h.WriteAt([]byte("x"), 1)
			mustManaged(t, err)
			var buf [3]byte
			_, err = h.ReadAt(buf[:], 0)
			mustManaged(t, err)
			if string(buf[:]) != "axc" {
				t.Fatal(buf)
			}
			mustManaged(t, h.Close())
			mustManaged(t, f.MkdirAll(ctx, old+"/new", 0755))
			mustManaged(t, f.Replace(ctx, old, dst, true))
			if _, err := f.Stat(ctx, dst+"/prev"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("merged entries: %v", err)
			}
			mustManaged(t, f.RemoveAll(ctx, dst))
			mustManaged(t, f.RemoveAll(ctx, dst))
			entries, err := f.ReadDir(ctx, base)
			mustManaged(t, err)
			if len(entries) != 0 {
				t.Fatalf("leftover %v", entries)
			}
		})
	}
}

func TestManagedExclusive(t *testing.T) {
	ctx := t.Context()
	f := open(t, podkit.Config{}).Files
	mustManaged(t, f.WriteFile(ctx, "/x", []byte("first"), 0600))
	var wg sync.WaitGroup
	started := make(chan struct{})
	done := make(chan error, 1)
	mustManaged(t, f.Exclusive(ctx, func(view *podkit.Files) error {
		wg.Go(func() { close(started); done <- f.WriteFile(ctx, "/x", []byte("second"), 0600) })
		<-started
		data, err := view.ReadFile(ctx, "/x")
		if err != nil || string(data) != "first" {
			return errors.New("concurrent overwrite")
		}
		return view.Remove(ctx, "/x")
	}))
	wg.Wait()
	mustManaged(t, <-done)
	data, err := f.ReadFile(ctx, "/x")
	if err != nil || string(data) != "second" {
		t.Fatalf("lost concurrent file %q %v", data, err)
	}
}

func TestManagedVolumeRoundTrip(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	vm := open(t, podkit.Config{Volumes: []podkit.Volume{{Dir: dir, GuestPath: "/vol", SizeBytes: new(int64(3))}}})
	f := vm.Files
	mustManaged(t, f.Mkdir(ctx, "/vol/sub", 0755))
	mustManaged(t, f.WriteFile(ctx, "/vol/sub/data", []byte("abc"), 0640))
	mustManaged(t, f.Chown(ctx, "/vol/sub/data", 1234, 4321))
	mustManaged(t, f.Link(ctx, "/vol/sub/data", "/vol/hard"))
	mustManaged(t, f.Symlink(ctx, "sub/data", "/vol/soft"))
	mustManaged(t, vm.Close())
	var buf bytes.Buffer
	mustManaged(t, podkit.ExportVolume(ctx, dir, &buf))
	to := filepath.Join(t.TempDir(), "copy")
	if err := podkit.ImportVolume(ctx, to, bytes.NewReader(buf.Bytes()[:len(buf.Bytes())/2])); err == nil {
		t.Fatal("accepted truncated volume")
	}
	if _, err := os.Stat(to); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("published incomplete volume: %v", err)
	}
	mustManaged(t, podkit.ImportVolume(ctx, to, &buf))
	vm = open(t, podkit.Config{Volumes: []podkit.Volume{{Dir: to, GuestPath: "/copy"}}})
	f = vm.Files
	info, err := f.Stat(ctx, "/copy/hard")
	mustManaged(t, err)
	st := info.Sys().(podkit.FileStat)
	if st.Nlink != 2 || st.UID != 1234 || st.GID != 4321 {
		t.Fatalf("metadata: %+v", st)
	}
	data, err := f.ReadFile(ctx, "/copy/soft")
	if err != nil || string(data) != "abc" {
		t.Fatalf("data: %q %v", data, err)
	}
	if err := f.WriteFile(ctx, "/copy/extra", []byte("x"), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("quota: %v", err)
	}
	if u := vm.Usage(); u.Volumes["/copy"] != 3 || u.VolumeError != nil {
		t.Fatalf("usage: %+v", u)
	}
}

func TestManagedTasks(t *testing.T) {
	for _, platform := range []string{podkit.LinuxARM64, podkit.LinuxAMD64} {
		t.Run(platform, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			vm, err := podkit.Open(ctx, podkit.Config{RootFS: testguest.RootFSFor(t, platform), Platform: platform, ResidentMemoryBytes: 32 << 20})
			mustManaged(t, err)
			defer vm.Close()
			other, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-c", "read value; echo $value"}})
			mustManaged(t, err)
			p, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-c", "sleep 300 & exit 7"}})
			mustManaged(t, err)
			x, err := p.Wait()
			mustManaged(t, err)
			if x.ExitCode != 7 || p.TreeTasks() == 0 {
				t.Fatalf("lost background task: %+v", x)
			}
			mustManaged(t, p.KillTree())
			mustManaged(t, p.KillTree())
			if u := vm.Usage(); u.Tasks != 1 || u.MemoryBytes == 0 || u.CPUTime == 0 || other.TreeTasks() != 1 || p.TreeTasks() != 0 {
				t.Fatalf("usage: %+v", u)
			}
			_, err = other.Stdin.Write([]byte("ok\n"))
			mustManaged(t, err)
			_, err = other.Wait()
			mustManaged(t, err)
			out, _ := other.Output()
			if string(out) != "ok\n" {
				t.Fatalf("other terminal: %q", out)
			}
			if u := vm.Usage(); u.MemoryBytes != 0 || u.Tasks != 0 {
				t.Fatalf("leaked resident pages: %+v", u)
			}
		})
	}
}

func TestManagedMemoryFiles(t *testing.T) {
	ctx := t.Context()
	vm := open(t, podkit.Config{ResidentMemoryBytes: 8192, RootFSSizeBytes: new(int64(4096))})
	mustManaged(t, vm.Files.WriteFile(ctx, "/dev/shm/a", make([]byte, 4097), 0600))
	mustManaged(t, vm.Files.WriteFile(ctx, "/disk", []byte("disk"), 0600))
	if u := vm.Usage(); u.MemoryBytes != 8192 || u.RootFSBytes != 4096 {
		t.Fatalf("usage: %+v", u)
	}
	if err := vm.Files.WriteFile(ctx, "/dev/shm/a", make([]byte, 8193), 0600); !errors.Is(err, podkit.ErrMemoryLimit) {
		t.Fatalf("memory file: %v", err)
	}
	if _, err := vm.Spawn(ctx, podkit.Command{Path: "sh"}); !errors.Is(err, podkit.ErrMemoryLimit) {
		t.Fatalf("exec admission: %v", err)
	}
	mustManaged(t, vm.Files.Remove(ctx, "/dev/shm/a"))
	mustManaged(t, vm.Files.WriteFile(ctx, "/dev/shm/b", make([]byte, 8192), 0600))
	if u := vm.Usage(); u.MemoryBytes != 8192 || u.Tasks != 0 {
		t.Fatalf("leaked memory: %+v", u)
	}
}

func TestManagedMoveSource(t *testing.T) {
	ctx := t.Context()
	vm := open(t, podkit.Config{Volumes: []podkit.Volume{{Dir: t.TempDir(), GuestPath: "/vol"}}})
	f := vm.Files
	for _, base := range []string{"/tmp", "/vol"} {
		dir := base + "/tree"
		name := dir + "/file"
		mustManaged(t, f.Mkdir(ctx, dir, 0755))
		mustManaged(t, f.WriteFile(ctx, name, []byte("ok"), 0600))
		mustManaged(t, f.Link(ctx, name, base+"/alias"))
		reader, err := f.Open(ctx, name)
		mustManaged(t, err)
		writer, err := f.OpenFile(ctx, base+"/alias", os.O_RDWR, 0600)
		mustManaged(t, err)
		mustManaged(t, f.Exclusive(ctx, func(locked *podkit.Files) error {
			for _, path := range []string{dir, name} {
				if err := locked.CheckMoveSource(ctx, path); !errors.Is(err, syscall.EBUSY) {
					t.Fatalf("writer through hard link %s: %v", path, err)
				}
			}
			return nil
		}))
		mustManaged(t, writer.Close())
		mustManaged(t, f.CheckMoveSource(ctx, dir))
		mustManaged(t, reader.Close())
	}
}
