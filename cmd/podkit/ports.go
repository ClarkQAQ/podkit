package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type portMapping struct {
	network string
	host    string
	guest   uint16
}

func parsePort(spec string) (portMapping, error) {
	addr, proto, explicit := strings.Cut(spec, "/")
	if !explicit {
		proto = "tcp"
	}
	bad := fmt.Errorf("invalid port mapping %q: expected [HOST:]HOSTPORT:PORT[/tcp|/udp]", spec)
	i := strings.LastIndexByte(addr, ':')
	if i < 1 || proto != "tcp" && proto != "udp" {
		return portMapping{}, bad
	}
	guest, err := strconv.ParseUint(addr[i+1:], 10, 16)
	if err != nil || guest == 0 {
		return portMapping{}, bad
	}
	host, port := "127.0.0.1", addr[:i]
	if strings.Contains(port, ":") {
		host, port, err = net.SplitHostPort(port)
		if err != nil || host == "" {
			return portMapping{}, bad
		}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return portMapping{}, bad
	}
	return portMapping{proto, net.JoinHostPort(host, port), uint16(guest)}, nil
}
