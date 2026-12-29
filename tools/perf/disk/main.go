// Command disk measures one operation per process on an Alpine directory disk.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func main() {
	dir := flag.String("dir", "", "directory disk")
	size := flag.Int64("size", 3072, "payload size in MiB for create")
	legacy := flag.Bool("legacy", false, "read using a VM instead of a stopped view")
	flag.Parse()
	if *dir == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: disk -dir path [-size MiB] create|list|read|stream|boot|rewrite")
		os.Exit(2)
	}
	if err := run(*dir, flag.Arg(0), *size, *legacy); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(dir, op string, size int64, legacy bool) error {
	ctx := context.Background()
	root, err := testguest.ReaderFor(podkit.LinuxARM64)
	if err != nil {
		return err
	}
	cfg := podkit.Config{Platform: podkit.LinuxARM64, RootFS: root, DataDir: dir, CPUs: 1, MemoryMiB: 1024, ResidentMemoryBytes: 1 << 30}
	start := time.Now()
	switch op {
	case "create":
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		cfg.RootFSSizeBytes = new(size<<20 + 4096)
		vm, err := podkit.Open(ctx, cfg)
		if err != nil {
			return err
		}
		defer vm.Close()
		if err := vm.Files.WriteFile(ctx, "/probe", []byte("ok"), 0644); err != nil {
			return err
		}
		file, err := vm.Files.OpenFile(ctx, "/payload", os.O_WRONLY|os.O_CREATE, 0644)
		if err != nil {
			return err
		}
		h := sha256.New()
		w := io.MultiWriter(file, h)
		buf := make([]byte, 1<<20)
		rng := rand.NewChaCha8([32]byte{})
		for range size {
			if _, err := rng.Read(buf); err != nil {
				return err
			}
			if _, err := w.Write(buf); err != nil {
				return err
			}
		}
		if err := file.Close(); err != nil {
			return err
		}
		fmt.Printf("written=%d bytes elapsed=%s ", vm.Usage().RootFSBytes, time.Since(start))
		if err := vm.Close(); err != nil {
			return err
		}
		fmt.Printf("flushed=%s\n", time.Since(start))
		return os.WriteFile(filepath.Join(dir, "payload.sha256"), h.Sum(nil), 0600)
	case "rewrite":
		return rewrite(ctx, cfg, start)
	case "boot":
		vm, err := podkit.Open(ctx, cfg)
		if err != nil {
			return err
		}
		defer vm.Close()
		elapsed := time.Since(start)
		r, err := vm.Exec(ctx, podkit.Command{Path: "/bin/cat", Args: []string{"/probe"}}, nil)
		if err != nil {
			return err
		}
		if string(r.Stdout) != "ok" || r.ExitCode != 0 {
			return fmt.Errorf("unexpected output %q, exit %d", r.Stdout, r.ExitCode)
		}
		fmt.Printf("open=%s command_done=%s\n", elapsed, time.Since(start))
		return vm.Close()
	}
	var files *podkit.Files
	if legacy {
		vm, err := podkit.Open(ctx, cfg)
		if err != nil {
			return err
		}
		defer vm.Close()
		files = vm.Files
	} else {
		view, err := podkit.OpenFiles(ctx, cfg)
		if err != nil {
			return err
		}
		defer view.Close()
		files = view.Files
	}
	elapsed := time.Since(start)
	switch op {
	case "list":
		entries, err := files.ReadDir(ctx, "/")
		if err != nil {
			return err
		}
		fmt.Printf("open=%s list=%s entries=%d\n", elapsed, time.Since(start), len(entries))
	case "read":
		data, err := files.ReadFile(ctx, "/probe")
		if err != nil {
			return err
		}
		if string(data) != "ok" {
			return fmt.Errorf("unexpected probe content: %q", data)
		}
		fmt.Printf("open=%s read=%s\n", elapsed, time.Since(start))
	case "stream":
		file, err := files.Open(ctx, "/payload")
		if err != nil {
			return err
		}
		defer file.Close()
		h := sha256.New()
		initial, err := io.CopyN(h, file, 1)
		if err != nil && err != io.EOF {
			return err
		}
		first := time.Since(start)
		n, err := io.Copy(h, file)
		if err != nil {
			return err
		}
		digest, err := os.ReadFile(filepath.Join(dir, "payload.sha256"))
		if err != nil {
			return err
		}
		if !bytes.Equal(h.Sum(nil), digest) {
			return fmt.Errorf("payload checksum mismatch")
		}
		fmt.Printf("open=%s first=%s total=%s copied=%d bytes\n", elapsed, first, time.Since(start), n+initial)
	default:
		return fmt.Errorf("unknown operation %q", op)
	}
	return nil
}

func rewrite(ctx context.Context, cfg podkit.Config, start time.Time) error {
	vm, err := podkit.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer vm.Close()
	file, err := vm.Files.OpenFile(ctx, "/payload", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if st.Size() == 0 {
		return fmt.Errorf("rewrite requires a nonempty payload")
	}
	off := rand.New(rand.NewPCG(1, 2)).Int64N(st.Size())
	var old [1]byte
	if _, err = file.ReadAt(old[:], off); err != nil {
		return err
	}
	if _, err = file.WriteAt([]byte{^old[0]}, off); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = vm.Close(); err != nil {
		return err
	}
	flushed := time.Since(start)
	cfg.RootFS, err = testguest.ReaderFor(cfg.Platform)
	if err != nil {
		return err
	}
	view, err := podkit.OpenFiles(ctx, cfg)
	if err != nil {
		return err
	}
	defer view.Close()
	f, err := view.Files.Open(ctx, "/payload")
	if err != nil {
		return err
	}
	defer f.Close()
	var got [1]byte
	if _, err = f.ReadAt(got[:], off); err != nil {
		return err
	}
	if got[0] != ^old[0] {
		return fmt.Errorf("lost write at offset %d", off)
	}
	fmt.Printf("offset=%d flushed=%s reopened=%s\n", off, flushed, time.Since(start))
	before, after := sha256.New(), sha256.New()
	w := io.MultiWriter(before, after)
	if _, err = io.CopyN(w, f, off); err != nil {
		return err
	}
	if _, err = io.ReadFull(f, got[:]); err != nil {
		return err
	}
	before.Write(old[:])
	after.Write(got[:])
	if _, err = io.Copy(w, f); err != nil {
		return err
	}
	checksum := filepath.Join(cfg.DataDir, "payload.sha256")
	want, err := os.ReadFile(checksum)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, before.Sum(nil)) {
		return fmt.Errorf("unrelated data changed")
	}
	return os.WriteFile(checksum, after.Sum(nil), 0600)
}
