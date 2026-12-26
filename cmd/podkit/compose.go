package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/compose-spec/compose-go/v2/types"
	"golang.org/x/term"
)

const composeUsage = `usage: podkit compose [-f FILE] [-p PROJECT] [--env-file FILE] COMMAND [OPTIONS] [SERVICE...]
Commands: config, build, pull, up, down, start, stop, restart, ps, logs, exec`

type composeCLI struct {
	state composeState
	*types.Project
	home                          storage.Home
	dir                           string
	action                        string
	selected                      []string
	order                         []string
	buildArgs                     []string
	build, noBuild, pull, noCache bool
	noRecreate, force, detach     bool
	all, quiet, follow, volumes   bool
	timeout                       int
}

func appendFlag(dst *[]string) func(string) error {
	return func(value string) error {
		*dst = append(*dst, value)
		return nil
	}
}

func composeCommand(args []string) (int, error) {
	var options compose.Options
	var home string
	top := flag.NewFlagSet("podkit compose", flag.ContinueOnError)
	top.Usage = func() { fmt.Fprintln(os.Stderr, composeUsage) }
	top.StringVar(&home, "home", "", "base directory for PodKit data")
	top.StringVar(&options.Name, "p", "", "project name")
	top.StringVar(&options.Name, "project-name", "", "project name")
	top.Func("f", "Compose file", appendFlag(&options.Files))
	top.Func("file", "Compose file", appendFlag(&options.Files))
	top.Func("env-file", "environment file", appendFlag(&options.EnvFiles))
	if err := top.Parse(args); err != nil {
		return composeFlagError(err)
	}
	if top.NArg() == 0 {
		return 2, errors.New(composeUsage)
	}
	c := &composeCLI{action: top.Arg(0), timeout: -1}
	fs := flag.NewFlagSet("podkit compose "+c.action, flag.ContinueOnError)
	fs.StringVar(&home, "home", home, "base directory for PodKit data")
	var execFlags []string
	var noTTY, interactive, tty bool
	switch c.action {
	case "config", "pull", "start":
	case "build":
		fs.BoolVar(&c.noCache, "no-cache", false, "skip cached build steps")
		fs.BoolVar(&c.pull, "pull", false, "refresh base images")
		fs.Func("build-arg", "build variable", appendFlag(&c.buildArgs))
	case "up":
		fs.BoolVar(&c.detach, "d", false, "run in the background")
		fs.BoolVar(&c.detach, "detach", false, "same as -d")
		fs.BoolVar(&c.build, "build", false, "build before starting")
		fs.BoolVar(&c.noBuild, "no-build", false, "never build")
		fs.BoolVar(&c.noRecreate, "no-recreate", false, "reuse existing containers")
		fs.BoolVar(&c.force, "force-recreate", false, "replace existing containers")
	case "down", "stop", "restart":
		fs.IntVar(&c.timeout, "t", -1, "stop timeout in seconds")
		fs.IntVar(&c.timeout, "timeout", -1, "same as -t")
		if c.action == "down" {
			fs.BoolVar(&c.volumes, "v", false, "remove project volumes")
			fs.BoolVar(&c.volumes, "volumes", false, "same as -v")
		}
	case "ps":
		fs.BoolVar(&c.all, "a", false, "include stopped containers")
		fs.BoolVar(&c.all, "all", false, "same as -a")
		fs.BoolVar(&c.quiet, "q", false, "only print names")
		fs.BoolVar(&c.quiet, "quiet", false, "same as -q")
	case "logs":
		fs.BoolVar(&c.follow, "f", false, "follow output")
		fs.BoolVar(&c.follow, "follow", false, "same as -f")
	case "exec":
		fs.BoolVar(&noTTY, "T", false, "disable pseudo-TTY")
		fs.BoolVar(&noTTY, "no-tty", false, "same as -T")
		fs.BoolVar(&interactive, "i", true, "forward stdin")
		fs.BoolVar(&interactive, "interactive", true, "same as -i")
		fs.BoolVar(&tty, "t", term.IsTerminal(int(os.Stdin.Fd())), "allocate a pseudo-TTY")
		fs.BoolVar(&tty, "it", tty, "same as -i -t")
		fs.BoolVar(&tty, "ti", tty, "same as -i -t")
		for _, name := range []string{"e", "env", "u", "user", "w", "workdir"} {
			fs.Func(name, "exec setting", func(value string) error { execFlags = append(execFlags, "-"+name, value); return nil })
		}
	default:
		return 2, fmt.Errorf("unknown compose command %q\n%s", c.action, composeUsage)
	}
	if err := fs.Parse(top.Args()[1:]); err != nil {
		return composeFlagError(err)
	}
	if c.build && c.noBuild {
		return 2, errors.New("--build and --no-build are mutually exclusive")
	}
	if c.force && c.noRecreate {
		return 2, errors.New("--force-recreate and --no-recreate are mutually exclusive")
	}
	if c.timeout < -1 {
		return 2, errors.New("invalid stop timeout")
	}
	if c.action == "exec" && fs.NArg() < 2 {
		return 2, errors.New("usage: podkit compose exec [OPTIONS] SERVICE PROGRAM [ARG...]")
	}
	if (c.action == "config" || c.action == "down") && fs.NArg() > 0 {
		return 2, fmt.Errorf("unexpected arguments to compose %s", c.action)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	c.home, err = storage.Home(home).Managed()
	if err != nil {
		return 1, err
	}
	c.Project, err = compose.Load(ctx, options)
	if err != nil {
		return 1, err
	}
	c.dir = c.home.Path("compose/" + c.Name)
	c.selected = fs.Args()
	if c.action == "exec" {
		c.selected = c.selected[:1]
	}
	c.order, err = compose.Order(c.Project, c.selected, c.action == "up" || c.action == "start")
	if err != nil {
		return 1, err
	}
	switch c.action {
	case "config":
		var data []byte
		if err = compose.Validate(c.Project, c.order); err == nil {
			data, err = c.Project.MarshalYAML()
			if err == nil {
				_, err = os.Stdout.Write(data)
			}
		}
	case "pull", "build":
		_, err = c.images(ctx)
	case "ps", "logs", "exec":
		if err = c.loadState(); err != nil {
			return 1, err
		}
		switch c.action {
		case "ps":
			err = c.ps()
		case "logs":
			err = c.logs(ctx, c.follow, nil)
		case "exec":
			info, _, err := c.existing(fs.Arg(0))
			if err != nil {
				return 1, err
			}
			if info.Name == "" {
				return 1, fmt.Errorf("service %q is not running", fs.Arg(0))
			}
			if interactive {
				execFlags = append(execFlags, "-i")
			}
			if !noTTY && tty {
				execFlags = append(execFlags, "-t")
			}
			execFlags = append(execFlags, "--home", string(c.home), info.Name)
			return execCommand(append(execFlags, fs.Args()[1:]...))
		}
	default:
		var sessions map[string]string
		err = c.lock(func() error {
			if c.action == "up" {
				var err error
				sessions, err = c.up(ctx)
				return err
			}
			return c.lifecycle(ctx)
		})
		if err == nil && c.action == "up" && !c.detach {
			err = c.logs(ctx, true, sessions)
		}
		if c.action == "up" && !c.detach && ctx.Err() != nil && len(sessions) > 0 {
			err = c.lock(func() error { return c.stopAttached(sessions) })
		}
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func composeFlagError(err error) (int, error) {
	if errors.Is(err, flag.ErrHelp) {
		return 0, nil
	}
	return 2, err
}

func (c *composeCLI) lock(fn func() error) error {
	if err := os.MkdirAll(c.dir, 0755); err != nil {
		return err
	}
	return filelock.WithStore(c.dir, os.O_RDWR|os.O_CREATE, func() error {
		if err := c.loadState(); err != nil {
			return err
		}
		return fn()
	})
}
