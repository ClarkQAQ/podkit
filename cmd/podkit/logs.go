package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

const logName = "output.log"

func logsCommand(args []string) (int, error) {
	fs := flag.NewFlagSet("podkit logs", flag.ContinueOnError)
	dir := fs.String("home", "", "base directory for containers")
	var follow bool
	fs.BoolVar(&follow, "f", false, "follow output until the container stops")
	fs.BoolVar(&follow, "follow", false, "same as -f")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if fs.NArg() != 1 {
		return 2, errors.New("usage: podkit logs [-f] NAME")
	}
	c, err := oci.InspectContainer(storage.Home(*dir), fs.Arg(0))
	if err != nil {
		return 1, err
	}
	f, err := os.Open(filepath.Join(c.Dir, logName))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	defer f.Close()
	for {
		if _, err := io.Copy(os.Stdout, f); err != nil {
			return 1, err
		}
		if !follow || !c.Running {
			return 0, nil
		}
		time.Sleep(200 * time.Millisecond)
		c.Running, err = vfs.DiskInUse(filepath.Join(c.Dir, "root.ugfs"))
		if err != nil {
			return 1, err
		}
	}
}
