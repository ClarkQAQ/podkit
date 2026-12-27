package podkit_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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

func TestFilesGuestRoundTrip(t *testing.T) {
	for _, platform := range []string{podkit.LinuxARM64, podkit.LinuxAMD64} {
		t.Run(platform, func(t *testing.T) {
			ctx := t.Context()
			cfg := podkit.Config{
				Platform: platform, DataDir: t.TempDir(), MemoryMiB: 128,
				RootFSSizeBytes: new(int64(4096)),
				Mounts:          []podkit.Mount{{HostPath: t.TempDir(), GuestPath: "/in", SizeBytes: new(int64(5))}},
				Volumes:         []podkit.Volume{{Dir: t.TempDir(), GuestPath: "/out", SizeBytes: new(int64(5))}},
			}
			reopen := func() *podkit.VM {
				cfg.RootFS = testguest.RootFSFor(t, platform)
				vm, err := podkit.Open(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { vm.Close() })
				return vm
			}
			vm := reopen()
			for _, path := range []string{"/in/config", "/root/config"} {
				if err := vm.Files.WriteFile(ctx, path, []byte("hello"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			r := shell(t, vm, "cat /in/config >/out/result && cat /root/config")
			if r.ExitCode != 0 || string(r.Stdout) != "hello" {
				t.Fatalf("copy: %+v", r)
			}
			for _, path := range []string{"/in/config", "/out/result", "/root/second"} {
				if r := shell(t, vm, "printf x >>"+path); r.ExitCode == 0 {
					t.Fatalf("guest exceeded limit on %s", path)
				}
			}
			if err := vm.Close(); err != nil {
				t.Fatal(err)
			}
			cfg.RootFSSizeBytes, cfg.Volumes[0].SizeBytes = nil, nil
			vm = reopen()
			for _, name := range []string{"/out/result", "/root/config"} {
				if err := vm.Files.WriteFile(ctx, name, make([]byte, 4097), 0600); !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("lost quota on %s: %v", name, err)
				}
				f, err := vm.Files.Open(ctx, name)
				if err != nil {
					t.Fatal(err)
				}
				var dst bytes.Buffer
				if _, err = io.Copy(&dst, f); err != nil || dst.String() != "hello" {
					t.Fatalf("read %s: %q, %v", name, dst.String(), err)
				}
				if err = f.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestFilesManage(t *testing.T) {
	ctx := t.Context()
	vm := open(t, podkit.Config{})
	d := vm.Files
	if err := d.MkdirAll(ctx, "/work/a/b", 0755); err != nil {
		t.Fatal(err)
	}
	if err := d.Mkdir(ctx, "/work/z", 0700); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile(ctx, "/work/file", []byte("log"), 0644); err != nil {
		t.Fatal(err)
	}
	f, err := d.OpenFile(ctx, "/work/file", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenFile(ctx, "/work/file", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if err := d.Rename(ctx, "/work/file", "/work/log"); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(f, "123"); err != nil {
		t.Fatal(err)
	}
	if err := d.Chmod(ctx, "/work/log", 0600); err != nil {
		t.Fatal(err)
	}
	st, err := d.Stat(ctx, "/work/log")
	if err != nil || st.Size() != 6 || st.Name() != "log" || st.Mode() != 0600 || st.ModTime().IsZero() {
		t.Fatal(st, err)
	}
	entries, err := d.ReadDir(ctx, "/work")
	if err != nil || len(entries) != 3 || !entries[0].IsDir() || entries[0].Name() != "a" || entries[1].Name() != "log" || entries[2].Name() != "z" {
		t.Fatal(entries, err)
	}
	if err := d.Remove(ctx, "/work/a"); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatal(err)
	}
	for _, name := range []string{"log", "a/b", "a", "z"} {
		if err := d.Remove(ctx, "/work/"+name); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := f.Stat(); err != nil || info.Size() != 6 {
		t.Fatal(info, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(nil); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
	if err := vm.Mount(ctx, podkit.Mount{HostPath: t.TempDir(), GuestPath: "/work", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile(ctx, "/work/test", nil, 0644); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	if err := d.Chmod(ctx, "/work", 0700); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := d.Stat(cancelled, "/"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestFilesQuota(t *testing.T) {
	ctx := t.Context()
	const size = int64(4096)
	vm := open(t, podkit.Config{
		RootFSSizeBytes: new(size),
		Volumes:         []podkit.Volume{{Dir: t.TempDir(), GuestPath: "/volume", SizeBytes: new(size)}},
	})
	if err := vm.Mount(ctx, podkit.Mount{HostPath: t.TempDir(), GuestPath: "/host", SizeBytes: new(size)}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/root/file", "/host/file", "/volume/file"} {
		if err := vm.Files.WriteFile(ctx, path, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := vm.Files.WriteFile(ctx, path, make([]byte, size+1), 0644); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("replace %s: %v", path, err)
		}
		if data, err := vm.Files.ReadFile(ctx, path); err != nil || string(data) != "abc" {
			t.Fatal(string(data), err)
		}
		f, err := vm.Files.OpenFile(ctx, path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		n, err := f.Write(make([]byte, size))
		if n != int(size)-3 || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("append %s: %d, %v", path, n, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := vm.Files.WriteFile(ctx, path+"2", []byte("x"), 0644); !errors.Is(err, syscall.ENOSPC) {
			t.Fatal(err)
		}
		if _, err := vm.Files.Stat(ctx, path+"2"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("failed write left a file: %v", err)
		}
		if err := vm.Files.WriteFile(ctx, path, make([]byte, size), 0644); err != nil {
			t.Fatalf("equal-sized replacement %s: %v", path, err)
		}
	}
}

func TestVolumeAliasQuotaBeforeSeed(t *testing.T) {
	parent := t.TempDir()
	t.Chdir(parent)
	cfg := podkit.Config{
		Platform: podkit.LinuxARM64, RootFS: testguest.Open(t),
		Volumes: []podkit.Volume{
			{Dir: "data", GuestPath: "/etc"},
			{Dir: filepath.Join(parent, "data"), GuestPath: "/copy", SizeBytes: new(int64(1))},
		},
	}
	vm, err := podkit.Open(t.Context(), cfg)
	if vm != nil {
		vm.Close()
	}
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("first alias ignored volume quota: %v", err)
	}
}

func TestVolumeQuotaAfterChdir(t *testing.T) {
	t.Chdir(t.TempDir())
	vm := open(t, podkit.Config{Volumes: []podkit.Volume{
		{Dir: "vol", GuestPath: "/data", SizeBytes: new(int64(3))},
	}})
	t.Chdir(t.TempDir())
	other := open(t, podkit.Config{Volumes: []podkit.Volume{{Dir: "vol", GuestPath: "/data"}}})
	if err := other.Files.WriteFile(t.Context(), "/data/test", []byte("free"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vm.Files.WriteFile(t.Context(), "/data/test", []byte("full"), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("lost volume quota after changing directory: %v", err)
	}
}

func TestFilesMountAfterClose(t *testing.T) {
	vm := open(t, podkit.Config{})
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	if err := vm.Mount(t.Context(), podkit.Mount{HostPath: t.TempDir(), GuestPath: "/data"}); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("mount after close: %v", err)
	}
}

func TestFailedOpenPreservesRootQuota(t *testing.T) {
	dir := t.TempDir()
	vm := open(t, podkit.Config{DataDir: dir, RootFSSizeBytes: new(int64(4096))})
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := podkit.Open(t.Context(), podkit.Config{
		Platform: podkit.LinuxARM64, RootFS: testguest.Open(t), DataDir: dir,
		RootFSSizeBytes: new(int64(8192)),
		Mounts:          []podkit.Mount{{HostPath: filepath.Join(t.TempDir(), "missing"), GuestPath: "/data"}},
	})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing bind directory: %v", err)
	}
	vm = open(t, podkit.Config{DataDir: dir})
	if err := vm.Files.WriteFile(t.Context(), "/file", make([]byte, 4097), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("failed open changed the saved quota: %v", err)
	}
}

func TestFilesGuestConcurrentAppend(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	vm := open(t, podkit.Config{RootFSSizeBytes: new(int64(4096))})
	p, err := vm.Spawn(ctx, podkit.Command{
		Path: "sh", Args: []string{"-ec", "printf '>'; read line; printf g >>/log"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var ready [1]byte
	if _, err := io.ReadFull(p.Stdout, ready[:]); err != nil || ready[0] != '>' {
		t.Fatal(ready, err)
	}
	if err := vm.Files.WriteFile(ctx, "/log", make([]byte, 4095), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := vm.Files.OpenFile(ctx, "/log", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.WriteString(p.Stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	n, writeErr := io.WriteString(f, "s")
	exit, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	data, err := vm.Files.ReadFile(ctx, "/log")
	if err != nil || len(data) != 4096 {
		t.Fatal(len(data), err)
	}
	if exit.ExitCode == 0 {
		if n != 0 || !errors.Is(writeErr, syscall.ENOSPC) || data[4095] != 'g' {
			t.Fatal(n, writeErr, data[4095])
		}
	} else if n != 1 || writeErr != nil || data[4095] != 's' {
		t.Fatal(n, writeErr, data[4095])
	}
}

func TestFilesConcurrentClose(t *testing.T) {
	ctx := t.Context()
	vm := open(t, podkit.Config{})
	f, err := vm.Files.OpenFile(ctx, "/log", os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			if _, err := f.Write([]byte("x")); err != nil {
				if !errors.Is(err, fs.ErrClosed) {
					t.Error(err)
				}
				return
			}
		}
	})
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if _, err := vm.Files.Open(ctx, "/log"); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := f.Stat(); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
}
