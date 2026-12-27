package vfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func checkHostUsage(t *testing.T, f *FS, path string, limit, used int64) {
	t.Helper()
	n, err := f.Lookup(path, true)
	check(t, err)
	gotLimit, gotUsed, err := n.HostUsage()
	check(t, err)
	if gotLimit != limit || gotUsed != used {
		t.Fatalf("%s used %d/%d, want %d/%d", path, gotUsed, gotLimit, used, limit)
	}
}

func TestHostQuotaWrites(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Mkdir(filepath.Join(dir, "sub"), 0755))
	check(t, os.WriteFile(filepath.Join(dir, "sub", "file"), []byte("1234"), 0644))
	f := New()
	defer f.Close()
	max := int64(6)
	check(t, f.MountWithSize(dir, "/dir", false, &max))
	checkHostUsage(t, f, "/dir", 6, 4)
	const path = "/dir/sub/file"
	check(t, f.Rename(path, path))
	checkHostUsage(t, f, "/dir", 6, 4)
	if err := f.WriteFile(path, []byte("1234567"), 0644); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("oversized overwrite: %v", err)
	}
	checkFile(t, f, path, "1234")
	if err := f.WriteFile("/dir/too-big", []byte("123"), 0644); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("oversized creation: %v", err)
	}
	if _, err := f.Lookup("/dir/too-big", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed write left an entry: %v", err)
	}
	file, err := f.Open(path, 2, 0)
	check(t, err)
	if count, err := file.WriteAt([]byte("56789"), 3); count != 3 || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("short write %d, %v", count, err)
	}
	checkFile(t, f, path, "123567")
	checkHostUsage(t, f, path, 6, 6)
	if err := file.Truncate(7); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("grew file past limit: %v", err)
	}
	check(t, file.Truncate(3))
	check(t, file.SetAppend(true))
	if count, err := file.WriteAt([]byte("abcd"), 0); count != 3 || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("short append %d, %v", count, err)
	}
	checkFile(t, f, path, "123abc")
	checkHostUsage(t, f, path, 6, 6)
	trunc, err := file.Reopen(2 | oTrunc)
	check(t, err)
	check(t, trunc.Close())
	check(t, file.Close())
	checkHostUsage(t, f, path, 6, 0)
	check(t, f.WriteFile("/dir/other", []byte("abc"), 0600))
	check(t, f.WriteFile(path, []byte("xyz"), 0600))
	check(t, f.Rename(path, "/dir/other"))
	checkHostUsage(t, f, "/dir", 6, 3)
	check(t, f.Link("/dir/other", "/dir/link"))
	check(t, f.Rename("/dir/other", "/dir/link"))
	checkHostUsage(t, f, "/dir", 6, 3)
	check(t, f.Unmount("/dir"))
	check(t, f.MountWithSize(dir, "/dir", false, &max))
	checkHostUsage(t, f, "/dir", 6, 3)
	check(t, f.Remove("/dir/other", false))
	checkHostUsage(t, f, "/dir", 6, 3)
	check(t, f.Remove("/dir/link", false))
	checkHostUsage(t, f, "/dir", 6, 0)
}

func TestHostQuotaCalibration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		f := New()
		defer f.Close()
		check(t, os.WriteFile(filepath.Join(dir, "big"), []byte("12345"), 0600))
		size := int64(4)
		check(t, f.MountWithSize(dir, "/limited", false, &size))
		check(t, f.Mount(dir, "/other", false))
		checkHostUsage(t, f, "/limited", 4, 5)
		checkHostUsage(t, f, "/other", 0, 0)
		check(t, f.WriteFile("/limited/big", []byte("abcde"), 0600))
		checkFile(t, f, "/limited/big", "abcde")
		check(t, f.WriteFile("/limited/big", []byte("abc"), 0600))
		checkHostUsage(t, f, "/limited", 4, 3)
		check(t, f.WriteFile("/other/more", []byte("456"), 0600))
		checkHostUsage(t, f, "/limited", 4, 3)
		time.Sleep(time.Second)
		checkHostUsage(t, f, "/limited", 4, 6)
		if err := f.WriteFile("/limited/big", []byte("abcd"), 0600); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("grew over-limit folder: %v", err)
		}
		check(t, os.Remove(filepath.Join(dir, "more")))
		time.Sleep(time.Second)
		check(t, f.WriteFile("/limited/big", []byte("abcd"), 0600))
		checkHostUsage(t, f, "/limited", 4, 4)
		check(t, os.WriteFile(filepath.Join(dir, "unobserved"), []byte("12"), 0600))
		check(t, f.Remove("/limited/unobserved", false))
		checkHostUsage(t, f, "/limited", 4, 4)
	})
}

func TestHostQuotaAfterUnmount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New()
		defer f.Close()
		dir := t.TempDir()
		check(t, f.MountWithSize(dir, "/mnt", false, new(int64(3))))
		first, err := f.Open("/mnt/file", oCreate|2, 0600)
		check(t, err)
		second, err := first.Reopen(2)
		check(t, err)
		check(t, f.Unmount("/mnt"))
		check(t, f.Rename("/mnt", "/x"))
		if path := first.Path(); path != "/mnt/file" {
			t.Fatalf("rename changed a detached handle to %q", path)
		}

		check(t, f.MountVolumeWithSize(t.TempDir(), "/mnt", false, true, new(int64(5))))
		current, err := f.Open("/mnt/file", oCreate|2, 0600)
		check(t, err)
		check(t, os.WriteFile(filepath.Join(dir, "external"), []byte("x"), 0600))
		time.Sleep(time.Second)
		_, err = first.WriteAt([]byte("a"), 0)
		check(t, err)
		check(t, first.Close())
		time.Sleep(time.Second)
		if n, err := second.WriteAt([]byte("bc"), 1); n != 1 || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("detached write: %d, %v", n, err)
		}
		check(t, second.Close())
		if _, err := first.host.root.Stat("."); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("last close left the detached root open: %v", err)
		}

		checkHostUsage(t, f, "/mnt", 5, 0)
		check(t, f.Unmount("/mnt"))
		time.Sleep(time.Second)
		_, err = current.WriteAt([]byte("12345"), 0)
		check(t, err)
		check(t, f.Close())
		if _, err := current.host.root.Stat("."); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("FS.Close left the detached volume open: %v", err)
		}
	})
}

func TestHostQuotaRepeatedTruncate(t *testing.T) {
	for _, kind := range []string{"bind", "volume"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := New()
				defer f.Close()
				dir := t.TempDir()
				limit := int64(6)
				if kind == "volume" {
					check(t, f.MountVolumeWithSize(dir, "/mnt", false, true, &limit))
					dir = filepath.Join(dir, "data")
				} else {
					check(t, f.MountWithSize(dir, "/mnt", false, &limit))
				}
				check(t, f.WriteFile("/mnt/other", []byte("abc"), 0600))
				scanned := f.mounts["/mnt"].usage.checked
				for range 16 {
					time.Sleep(time.Millisecond)
					n, err := f.Open("/mnt/hot", oTrunc|oCreate|1, 0600)
					check(t, err)
					_, err = n.WriteAt([]byte("x"), 0)
					check(t, err)
					check(t, n.Close())
				}
				checkHostUsage(t, f, "/mnt", limit, 4)
				if f.mounts["/mnt"].usage.checked != scanned {
					t.Fatal("truncate/write loop triggered a full scan")
				}

				// An external append followed by a guest append must not
				// make the whole file eligible for a credit on truncate.
				host, err := os.OpenFile(filepath.Join(dir, "hot"), os.O_APPEND|os.O_WRONLY, 0)
				check(t, err)
				_, err = host.Write([]byte("y"))
				check(t, err)
				check(t, host.Close())
				n, err := f.Open("/mnt/hot", oAppend|1, 0)
				check(t, err)
				_, err = n.WriteAt([]byte("z"), 0)
				check(t, err)
				check(t, n.Truncate(0))
				check(t, n.Close())
				checkHostUsage(t, f, "/mnt", limit, 3)
			})
		})
	}
}

func TestNamedVolumeQuotaLinks(t *testing.T) {
	dir := t.TempDir()
	f, g := New(), New()
	defer f.Close()
	defer g.Close()
	check(t, f.MountVolumeWithSize(dir, "/vol", false, true, new(int64(3))))
	check(t, g.MountVolume(dir, "/vol", false, true))
	check(t, f.WriteFile("/vol/file", []byte("abc"), 0600))
	check(t, g.Link("/vol/file", "/vol/hard"))
	check(t, f.Remove("/vol/file", false))
	checkHostUsage(t, g, "/vol", 3, 3)

	// Simulate a second VM inserting a link between resolving the
	// destination and acquiring the volume lock for the write.
	stale, err := f.openTarget("/vol/link", oCreate|oTrunc|1)
	check(t, err)
	err = g.Symlink("hard", "/vol/link")
	if err != nil && runtime.GOOS == "windows" {
		t.Skipf("cannot create a symlink: %v", err)
	}
	check(t, err)
	if err := stale.writeHostFile([]byte("1234"), 0600); !errors.Is(err, syscall.ESTALE) {
		t.Fatalf("stale replacement: %v", err)
	}
	if err := stale.openHost(0600); !errors.Is(err, syscall.ESTALE) {
		t.Fatalf("stale truncation: %v", err)
	}
	checkFile(t, f, "/vol/hard", "abc")
	check(t, f.WriteFile("/vol/link", []byte("xy"), 0600))
	checkFile(t, g, "/vol/hard", "xy")
	n, err := f.Open("/vol/link", oTrunc|1, 0)
	check(t, err)
	check(t, n.Close())
	check(t, g.Rename("/vol/link", "/vol/alias"))
	check(t, f.Remove("/vol/alias", false))
	checkFile(t, g, "/vol/hard", "")
	checkHostUsage(t, g, "/vol", 3, 0)
}

func TestHostQuotaIncremental(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		for i := range 256 {
			check(t, os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), []byte("x"), 0600))
		}
		f := New()
		defer f.Close()
		check(t, f.MountWithSize(dir, "/dir", false, new(int64(512))))
		n, err := f.Open("/dir/0", oAppend|1, 0)
		check(t, err)
		defer n.Close()
		scanned := n.host.usage.checked
		for range 256 {
			time.Sleep(time.Millisecond)
			_, err := n.WriteAt([]byte("a"), 0)
			check(t, err)
		}
		checkHostUsage(t, f, "/dir", 512, 512)
		if scanned != n.host.usage.checked {
			t.Fatal("rescanned the directory before the calibration interval")
		}
	})
}

func TestNamedVolumeQuota(t *testing.T) {
	dir := t.TempDir()
	f := New()
	defer f.Close()
	check(t, f.Mkdir("/vol", 0755))
	check(t, f.WriteFile("/vol/seed", []byte("1234"), 0644))
	limit := int64(3)
	if err := f.MountVolumeWithSize(dir, "/vol", false, false, &limit); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("seeded oversized volume: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published partial volume: %v", err)
	}
	limit = 5
	check(t, f.MountVolumeWithSize(dir, "/vol", false, false, &limit))
	checkHostUsage(t, f, "/vol", 5, 4)
	g := New()
	defer g.Close()
	check(t, g.MountVolume(dir, "/second", false, false))
	check(t, g.WriteFile("/second/more", []byte("5"), 0600))
	checkHostUsage(t, f, "/vol", 5, 5)
	if err := f.WriteFile("/vol/seed", []byte("12345"), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("unexpected shared overwrite: %v", err)
	}
	checkFile(t, g, "/second/seed", "1234")
	check(t, f.Unmount("/vol"))
	limit = 2
	check(t, f.MountVolumeWithSize(dir, "/vol", false, false, &limit))
	checkHostUsage(t, g, "/second", 2, 5)
	check(t, g.WriteFile("/second/seed", []byte("1"), 0600))
	checkHostUsage(t, f, "/vol", 2, 2)
	check(t, f.Unmount("/vol"))
	limit = 0
	check(t, f.MountVolumeWithSize(dir, "/vol", false, false, &limit))
	check(t, g.WriteFile("/second/more", []byte("123456"), 0600))
	checkHostUsage(t, g, "/second", 0, 0)
	check(t, f.Unmount("/vol"))
	limit = 1
	check(t, f.MountVolumeWithSize(t.TempDir(), "/vol", false, true, &limit))
	checkHostUsage(t, f, "/vol", 1, 0)
}

func TestNamedVolumeQuotaProcesses(t *testing.T) {
	const size = 1 << 20
	f := New()
	defer f.Close()
	appendChunk := func() {
		n, err := f.Open("/data/stream", oCreate|oAppend|1, 0600)
		check(t, err)
		defer n.Close()
		written, err := n.WriteAt(make([]byte, size*3/4), 0)
		if !(written == size*3/4 && err == nil || written == size/4 && errors.Is(err, syscall.ENOSPC)) {
			t.Fatalf("append: %d, %v", written, err)
		}
	}
	if dir := os.Getenv("PODKIT_TEST_QUOTA_DIR"); dir != "" {
		check(t, f.MountVolume(dir, "/data", false, false))
		_, err := os.Stdout.Write([]byte("ready"))
		check(t, err)
		_, err = io.Copy(io.Discard, os.Stdin)
		check(t, err)
		switch os.Getenv("PODKIT_TEST_QUOTA_ACTION") {
		case "append":
			appendChunk()
			return
		case "crash":
			m := f.mounts["/data"]
			err := m.withUsage(true, func() error {
				check(t, m.root.WriteFile("crash", []byte("!"), 0600))
				os.Exit(23)
				return nil
			})
			t.Fatalf("expected process exit: %v", err)
		}
		err = f.WriteFile("/data/child", make([]byte, size), 0600)
		if err != nil && !errors.Is(err, syscall.ENOSPC) {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	limit := int64(size)
	check(t, f.MountVolumeWithSize(dir, "/data", false, false, &limit))
	start := func(action string) func() error {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNamedVolumeQuotaProcesses$")
		cmd.Env = append(os.Environ(), "PODKIT_TEST_QUOTA_DIR="+dir, "PODKIT_TEST_QUOTA_ACTION="+action)
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		check(t, err)
		out, err := cmd.StdoutPipe()
		check(t, err)
		check(t, cmd.Start())
		var ready [5]byte
		_, err = io.ReadFull(out, ready[:])
		check(t, err)
		if !bytes.Equal(ready[:], []byte("ready")) {
			t.Fatalf("child did not start: %q", ready)
		}
		check(t, in.Close())
		return func() error {
			data, err := io.ReadAll(out)
			check(t, err)
			err = cmd.Wait()
			if err != nil && len(data) != 0 {
				t.Logf("child output: %s", data)
			}
			return err
		}
	}
	wait := start("")
	err := f.WriteFile("/data/parent", make([]byte, size), 0600)
	if err != nil && !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	check(t, wait())
	checkHostUsage(t, f, "/data", size, size)
	entries, err := os.ReadDir(filepath.Join(dir, "data"))
	check(t, err)
	if len(entries) != 1 {
		t.Fatalf("expected one successful write, got %d", len(entries))
	}
	check(t, f.Remove("/data/"+entries[0].Name(), false))
	wait = start("append")
	appendChunk()
	check(t, wait())
	checkHostUsage(t, f, "/data", size, size)
	stream, err := os.Stat(filepath.Join(dir, "data", "stream"))
	check(t, err)
	if stream.Size() != size {
		t.Fatalf("concurrent append produced %d bytes", stream.Size())
	}
	check(t, f.Remove("/data/stream", false))
	wait = start("crash")
	var exit *exec.ExitError
	if err := wait(); !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("missing interrupted write: %v", err)
	}
	checkHostUsage(t, f, "/data", size, 1)
	if err := f.WriteFile("/data/after", make([]byte, size), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("missed pending charge after crash: %v", err)
	}
}
