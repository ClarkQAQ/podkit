package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
)

type networkInfo struct {
	Ports     []string           `json:"ports,omitempty"`
	IPAddress string             `json:"ip_address,omitempty"`
	Networks  []local.Attachment `json:"networks,omitempty"`
}

type session struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	networkInfo
	Detached bool `json:"detached,omitempty"`
}

func readSession(dir string) (session, error) {
	var s session
	b, err := os.ReadFile(filepath.Join(dir, "running.json"))
	if err == nil {
		err = json.Unmarshal(b, &s)
		if err == nil && (s.ID == "" || filepath.Base(s.ID) != s.ID) {
			err = fmt.Errorf("invalid session ID in %s", dir)
		}
	}
	return s, err
}

func containerNetwork(c oci.ContainerInfo, cfg launchConfig) networkInfo {
	if c.Running {
		if s, err := readSession(c.Dir); err == nil {
			return s.networkInfo
		}
	}
	info := networkInfo{Ports: cfg.Ports, Networks: cfg.Networks}
	if cfg.IPAddress.IsValid() {
		info.IPAddress = cfg.IPAddress.String()
	}
	return info
}

// On Unix a socket pathname must fit in sockaddr_un. A temporary alias
// permits long --home paths without moving the socket out of the container.
func socketPath(path string) (string, func(), error) {
	if len(path) < 104 {
		return path, func() {}, nil
	}
	tmp, err := os.MkdirTemp("/tmp", "podkit-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	if err := os.Symlink(filepath.Dir(path), filepath.Join(tmp, "c")); err != nil {
		cleanup()
		return "", nil, err
	}
	return filepath.Join(tmp, "c", filepath.Base(path)), cleanup, nil
}

func listenSession(dir string) (net.Listener, error) {
	if runtime.GOOS == "windows" {
		return net.Listen("tcp4", "127.0.0.1:0")
	}
	socket := filepath.Join(dir, "control.sock")
	path, cleanup, err := socketPath(socket)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	// The VM already owns the disk lock, so a socket here belongs to a
	// previous process that terminated before cleanup.
	if st, err := os.Lstat(socket); err == nil && st.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(socket); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	return ln, nil
}

func dialSession(s session) (net.Conn, error) {
	return dialControl(s, 'E')
}

func dialControl(s session, op byte) (net.Conn, error) {
	if s.Address == "" {
		return nil, errors.New("container was launched by an older CLI, restart it to enable exec")
	}
	network, address := "tcp4", s.Address
	if runtime.GOOS != "windows" {
		path, cleanup, err := socketPath(s.Address)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		network, address = "unix", path
	}
	conn, err := net.Dial(network, address)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append([]byte(s.ID), op)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// One listener is owned by one running VM. Publish it only after bind,
// and close every active exec connection before releasing the disk lock.
func startSession(ctx context.Context, dir string, vm *podkit.VM, main *podkit.Process, base podkit.Command, info networkInfo) (func(), error) {
	ln, err := listenSession(dir)
	if err != nil {
		return nil, err
	}
	s := session{ID: rand.Text(), networkInfo: info, Address: ln.Addr().String(), Detached: isWorker()}
	if ln.Addr().Network() == "unix" {
		s.Address = filepath.Join(dir, "control.sock")
	}
	path := filepath.Join(dir, "running.json")
	ctx, cancel := context.WithCancel(ctx)
	var handlers sync.WaitGroup
	closeSession := func() {
		cancel()
		ln.Close()
		os.Remove(path)
		if ln.Addr().Network() == "unix" {
			os.Remove(s.Address)
		}
		handlers.Wait()
	}
	if err := writeJSON(path, s); err != nil {
		closeSession()
		return nil, err
	}
	handlers.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			handlers.Go(func() {
				defer conn.Close()
				// Stop blocked input on shutdown but let an active command
				// report its exit status before closing the connection.
				stopDeadline := context.AfterFunc(ctx, func() {
					now := time.Now()
					conn.SetReadDeadline(now)
					conn.SetWriteDeadline(now.Add(time.Second))
				})
				defer stopDeadline()
				header := make([]byte, len(s.ID)+1)
				if _, err := io.ReadFull(conn, header); err != nil || string(header[:len(s.ID)]) != s.ID {
					return
				}
				switch header[len(s.ID)] {
				case 'E':
					serveExec(ctx, conn, vm, base)
				case 'S':
					var timeout int
					if json.NewDecoder(conn).Decode(&timeout) == nil {
						stopGuest(ctx, main, timeout)
					}
				}
			})
		}
	})
	return closeSession, nil
}
