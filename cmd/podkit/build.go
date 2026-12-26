package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/build"
	"github.com/ClarkQAQ/podkit/storage"
)

func buildCommand(args []string) (int, error) {
	var opts build.Options
	fs := flag.NewFlagSet("podkit build", flag.ContinueOnError)
	home := fs.String("home", "", "base directory for images and build cache")
	fs.StringVar(&opts.Dockerfile, "f", "", "read instructions from FILE")
	fs.StringVar(&opts.Dockerfile, "file", "", "same as -f")
	tag := func(value string) error {
		opts.Tags = append(opts.Tags, value)
		return nil
	}
	fs.Func("t", "name and tag the image (repeatable)", tag)
	fs.Func("tag", "same as -t", tag)
	fs.StringVar(&opts.Target, "target", "", "build a specific stage")
	fs.BoolVar(&opts.Pull, "pull", false, "refresh base images")
	fs.BoolVar(&opts.NoCache, "no-cache", false, "execute every build step")
	platformFlag(fs, &opts.Platform)
	opts.Args = map[string]string{}
	fs.Func("build-arg", "set NAME[=VALUE] (repeatable)", func(value string) error {
		k, v, ok := strings.Cut(value, "=")
		if k == "" {
			return errors.New("missing build argument name")
		}
		if !ok {
			if v, ok = os.LookupEnv(k); !ok {
				delete(opts.Args, k)
				return nil
			}
		}
		opts.Args[k] = v
		return nil
	})
	const usage = "usage: podkit build [flags] DIRECTORY"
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
	if fs.NArg() != 1 {
		return 2, errors.New(usage)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	progress := pullOutput{out: os.Stderr, tty: progressTTY()}
	defer progress.finish()
	opts.Home, opts.Context = storage.Home(*home), fs.Arg(0)
	opts.Output, opts.Progress = os.Stderr, progress.show
	img, err := build.Build(ctx, opts)
	if err != nil {
		if ctx.Err() != nil {
			return 130, ctx.Err()
		}
		return 1, err
	}
	id := img.Digest()
	if err := img.Close(); err != nil {
		return 1, err
	}
	fmt.Println(id)
	return 0, nil
}

func builderCommand(args []string) (int, error) {
	i := homePrefix(args)
	if i == len(args) || args[i] == "-h" || args[i] == "--help" {
		fmt.Println("podkit builder prune")
		return 0, nil
	}
	if args[i] != "prune" {
		return 2, fmt.Errorf("unknown builder command: %s", args[i])
	}
	fs := flag.NewFlagSet("podkit builder prune", flag.ContinueOnError)
	home := fs.String("home", "", "base directory for build cache")
	if err := fs.Parse(append(args[:i:i], args[i+1:]...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if fs.NArg() != 0 {
		return 2, errors.New("usage: podkit builder prune [flags]")
	}
	pruned, err := build.Prune(storage.Home(*home))
	if err != nil {
		return 1, err
	}
	if !pruned {
		fmt.Fprintln(os.Stderr, "Build cache is in use, skipping prune")
	}
	return 0, nil
}
