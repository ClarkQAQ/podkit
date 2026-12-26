package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func (c *composeCLI) ps() error {
	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if !c.quiet {
		fmt.Fprintln(out, "NAME\tSERVICE\tSTATUS\tNETWORK\tIP\tPORTS\tIMAGE")
	}
	for _, key := range c.order {
		info, cfg, err := c.existing(key)
		if err != nil {
			return err
		}
		if info.Name == "" || !info.Running && !c.all {
			continue
		}
		if c.quiet {
			fmt.Fprintln(out, info.Name)
			continue
		}
		state := "stopped"
		status, err := readStatus(info.Dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if info.Running {
			state = "running"
			if status.Health != "" {
				state += " (" + status.Health + ")"
			}
		} else if status.ExitCode != nil {
			state = fmt.Sprintf("exited (%d)", *status.ExitCode)
		}
		n := containerNetwork(info, cfg)
		network, ip := n.columns(cfg)
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", info.Name, key, state, network, ip, strings.Join(n.Ports, ","), shortRef(info.Reference))
	}
	return out.Flush()
}

func (c *composeCLI) logs(ctx context.Context, follow bool, sessions map[string]string) error {
	type stream struct {
		service, dir string
		reader       *bufio.Reader
	}
	var streams []stream
	for _, key := range c.order {
		info, _, err := c.existing(key)
		if err != nil {
			return err
		}
		if info.Name == "" {
			continue
		}
		file, err := os.Open(filepath.Join(info.Dir, logName))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		defer file.Close()
		streams = append(streams, stream{key, info.Dir, bufio.NewReader(file)})
	}
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for len(streams) > 0 {
		live := streams[:0]
		for _, s := range streams {
			if follow {
				running, err := vfs.DiskInUse(filepath.Join(s.dir, "root.ugfs"))
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if running && sessions != nil {
					session, err := readSession(s.dir)
					running = err == nil && session.ID == sessions[s.service]
				}
				if running {
					live = append(live, s)
				}
			}
			for {
				line, err := s.reader.ReadString('\n')
				if len(line) > 0 {
					if _, e := fmt.Fprintf(os.Stdout, "%s | %s", s.service, line); e != nil {
						return e
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
				if ctx.Err() != nil {
					return nil
				}
			}
		}
		streams = live
		if len(streams) > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		}
	}
	return nil
}
