package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func transferImage(action string, args []string) (int, error) {
	fs := flag.NewFlagSet("podkit "+action, flag.ContinueOnError)
	dir := fs.String("home", "", "base directory for images and containers")
	var pull, file, platform string
	platformFlag(fs, &platform)
	if action == "pull" || action == "save" {
		fs.StringVar(&pull, "pull", "missing", "missing, always or never")
	}
	switch action {
	case "save":
		fs.StringVar(&file, "o", "-", "write archive to FILE or - for stdout")
		fs.StringVar(&file, "output", "-", "same as -o")
	case "load":
		fs.StringVar(&file, "i", "-", "read archive from FILE or - for stdin")
		fs.StringVar(&file, "input", "-", "same as -i")
	}
	usage := "usage: " + fs.Name() + " [flags]" + map[string]string{
		"pull": " IMAGE", "save": " IMAGE", "import": " FILE|- [REPOSITORY[:TAG]]",
	}[action]
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	opts := oci.Options{Home: storage.Home(*dir), Platform: platform, Pull: oci.PullPolicy(pull)}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var img *oci.Image
	var err error
	switch action {
	case "pull", "save":
		if fs.NArg() != 1 {
			return 2, errors.New(usage)
		}
		if err := opts.Pull.Validate(); err != nil {
			return 2, err
		}
		progress := pullOutput{out: os.Stderr, tty: progressTTY()}
		defer progress.finish()
		opts.Progress = progress.show
		if action == "pull" {
			img, err = oci.Pull(ctx, fs.Arg(0), opts)
		} else {
			err = saveImage(ctx, fs.Arg(0), file, opts)
		}
	case "import":
		if fs.NArg() < 1 || fs.NArg() > 2 {
			return 2, errors.New(usage)
		}
		img, err = importImage(ctx, fs.Arg(0), fs.Arg(1), opts)
	case "load":
		if fs.NArg() != 0 {
			return 2, errors.New(usage)
		}
		img, err = importImage(ctx, file, "", opts)
	}
	if err != nil {
		if ctx.Err() != nil {
			return 130, ctx.Err()
		}
		return 1, err
	}
	if img != nil {
		result := img.Digest()
		if action != "pull" {
			for _, ref := range img.References() {
				result += " " + shortRef(ref)
			}
		}
		if err := img.Close(); err != nil {
			return 1, err
		}
		fmt.Println(result)
	}
	return 0, nil
}

func importImage(ctx context.Context, file, tag string, opts oci.Options) (*oci.Image, error) {
	if file != "-" {
		src, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer src.Close()
		return oci.Import(ctx, src, tag, opts)
	}
	// Preserve seekable stdin so redirected files don't need a temporary copy.
	if info, err := os.Stdin.Stat(); err == nil && info.Mode().IsRegular() {
		return oci.Import(ctx, os.Stdin, tag, opts)
	}
	// Closing inherited stdin cannot interrupt a blocked read on every host.
	r, w := io.Pipe()
	defer r.Close()
	stop := context.AfterFunc(ctx, func() { w.CloseWithError(ctx.Err()) })
	defer stop()
	go func() {
		_, err := io.Copy(w, os.Stdin)
		w.CloseWithError(err)
	}()
	return oci.Import(ctx, r, tag, opts)
}

func saveImage(ctx context.Context, ref, file string, opts oci.Options) error {
	if file == "-" {
		if info, err := os.Stdout.Stat(); err == nil && info.Mode().IsRegular() {
			return oci.Save(ctx, ref, os.Stdout, opts)
		}
		// A downstream process may stop reading without closing stdout.
		r, w := io.Pipe()
		stop := context.AfterFunc(ctx, func() { r.CloseWithError(ctx.Err()) })
		defer stop()
		done := make(chan error, 1)
		go func() {
			_, err := io.Copy(os.Stdout, r)
			r.CloseWithError(err)
			done <- err
		}()
		err := oci.Save(ctx, ref, w, opts)
		w.CloseWithError(err)
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".podkit-save-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = oci.Save(ctx, ref, tmp, opts)
	if err := errors.Join(err, tmp.Close(), ctx.Err()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
