package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func stopGuest(ctx context.Context, p *podkit.Process, timeout int) {
	if timeout > 0 {
		p.Signal("TERM")
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(timeout) * time.Second):
		}
	}
	p.Signal("KILL")
}

func stopFlags(fs *flag.FlagSet, timeout *int) {
	fs.IntVar(timeout, "time", 10, "seconds to wait after TERM before KILL")
	fs.IntVar(timeout, "t", 10, "same as --time")
}

func stopCommand(args []string) (int, error) {
	fs := flag.NewFlagSet("podkit stop", flag.ContinueOnError)
	dir := fs.String("home", "", "base directory for containers")
	var timeout int
	stopFlags(fs, &timeout)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if fs.NArg() == 0 || timeout < 0 {
		return 2, errors.New("usage: podkit stop [--home DIR] [-t SECONDS] NAME [NAME...]")
	}
	var result error
	for _, name := range fs.Args() {
		c, err := oci.InspectContainer(storage.Home(*dir), name)
		if err == nil && c.Running {
			err = stopContainer(c, timeout)
		}
		if err != nil {
			result = errors.Join(result, err)
		} else {
			fmt.Println(name)
		}
	}
	if result != nil {
		return 1, result
	}
	return 0, nil
}

var errStopped = errors.New("container stopped")

func activeSession(c oci.ContainerInfo) (session, error) {
	// The disk is locked slightly before Spawn publishes the session,
	// and stays locked while the exiting VM flushes its writable layer.
	disk := filepath.Join(c.Dir, "root.ugfs")
	s, err := readSession(c.Dir)
	for i := 0; i < 10 && errors.Is(err, os.ErrNotExist); i++ {
		busy, e := vfs.DiskInUse(disk)
		if e != nil {
			return s, e
		}
		if !busy {
			return s, errStopped
		}
		time.Sleep(50 * time.Millisecond)
		s, err = readSession(c.Dir)
	}
	if errors.Is(err, os.ErrNotExist) {
		return s, fmt.Errorf("container %q has no active CLI session", c.Name)
	}
	return s, err
}

func stopContainer(c oci.ContainerInfo, timeout int) error {
	disk := filepath.Join(c.Dir, "root.ugfs")
	s, err := activeSession(c)
	if errors.Is(err, errStopped) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := saveLegacyIP(c.Dir, s.IPAddress); err != nil {
		return err
	}
	if s.Address == "" {
		// Sessions of older CLIs still poll their per-run stop file.
		request := filepath.Join(c.Dir, ".stop-"+s.ID)
		if err := writeJSON(request, timeout); err != nil {
			return err
		}
		defer os.Remove(request)
	} else {
		conn, err := dialControl(s, 'S')
		if err != nil {
			return err
		}
		err = json.NewEncoder(conn).Encode(timeout)
		conn.Close()
		if err != nil {
			return err
		}
	}
	// Wait for the disk flush and unlock before a restart.
	deadline := time.Now().Add(time.Duration(timeout)*time.Second + 5*time.Second)
	for time.Now().Before(deadline) {
		busy, err := vfs.DiskInUse(disk)
		if err != nil || !busy {
			return err
		}
		if current, err := readSession(c.Dir); err == nil && current.ID != s.ID {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out stopping container %q", c.Name)
}
