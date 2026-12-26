package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ClarkQAQ/podkit"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type containerStatus struct {
	Health   string `json:"health,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
}

func readStatus(dir string) (containerStatus, error) {
	var s containerStatus
	data, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	return s, err
}

func probeCommand(base podkit.Command, test []string) (podkit.Command, error) {
	cmd := podkit.Command{User: base.User, Dir: base.Dir, Env: base.Env, Capabilities: base.Capabilities}
	if len(test) < 2 {
		return cmd, errors.New("missing healthcheck command")
	}
	switch test[0] {
	case "CMD":
		cmd.Path, cmd.Args = test[1], test[2:]
	case "CMD-SHELL":
		cmd.Path, cmd.Args = "/bin/sh", []string{"-c", test[1]}
	default:
		return cmd, fmt.Errorf("invalid healthcheck type %q", test[0])
	}
	return cmd, nil
}

// The worker owns the probe for the whole service lifetime, including after
// compose up -d returns. Stop it before publishing the final exit code.
func trackStatus(ctx context.Context, dir string, vm *podkit.VM, base podkit.Command, check *v1.HealthConfig, startInterval time.Duration) (func(int) error, error) {
	path := filepath.Join(dir, "status.json")
	var status containerStatus
	var probe podkit.Command
	if check != nil && len(check.Test) > 0 && check.Test[0] != "NONE" {
		var err error
		probe, err = probeCommand(base, check.Test)
		if err != nil {
			return nil, err
		}
		status.Health = "starting"
	}
	if err := writeJSON(path, status); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	if status.Health == "" {
		close(done)
	} else {
		go func() {
			defer close(done)
			interval, timeout, retries := check.Interval, check.Timeout, check.Retries
			if interval <= 0 {
				interval = 30 * time.Second
			}
			if timeout <= 0 {
				timeout = 30 * time.Second
			}
			if retries <= 0 {
				retries = 3
			}
			start := time.Now()
			failures := 0
			delay := func() time.Duration {
				if status.Health == "starting" && time.Since(start) < check.StartPeriod {
					if startInterval > 0 {
						return startInterval
					}
					return 5 * time.Second
				}
				return interval
			}
			timer := time.NewTimer(delay())
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-timer.C:
					run, stop := context.WithTimeout(ctx, timeout)
					result, err := vm.Exec(run, probe, nil)
					ok := err == nil && run.Err() == nil && result.ExitCode == 0
					stop()
					prev := status.Health
					if ok {
						status.Health = "healthy"
						failures = 0
					} else if status.Health != "starting" || now.Sub(start) >= check.StartPeriod {
						failures++
						if failures >= retries {
							status.Health = "unhealthy"
						}
					}
					if status.Health != prev {
						if err := writeJSON(path, status); err != nil {
							status.Health = prev
						}
					}
					timer.Reset(delay())
				}
			}
		}()
	}
	return func(code int) error {
		cancel()
		<-done
		return writeJSON(path, containerStatus{ExitCode: &code})
	}, nil
}
