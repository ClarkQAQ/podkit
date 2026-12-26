package usb

import (
	"encoding/json"
	"errors"
	"fmt"
)

type portState struct {
	Ports     int   `json:"ports"`
	Connected []int `json:"connected"`
}

func (c *Controller) SaveState(dst map[string]json.RawMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.probed {
		dst["usb"] = json.RawMessage("null")
		return nil
	}
	if c.pending != 0 || c.active != 0 {
		return errors.New("USB requests pending")
	}
	s := portState{Ports: len(c.ports), Connected: []int{}}
	for i, p := range c.ports {
		if p.backend != nil {
			s.Connected = append(s.Connected, i)
		}
	}
	dst["usb"], _ = json.Marshal(s)
	return nil
}
func (c *Controller) RestoreState(src map[string]json.RawMessage) error {
	b := src["usb"]
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var s portState
	if e := json.Unmarshal(b, &s); e != nil {
		return e
	}
	if s.Ports < 1 || s.Ports > 8 {
		return errors.New("invalid snapshot USB port count")
	}
	for _, i := range s.Connected {
		if i < 0 || i >= s.Ports {
			return errors.New("invalid snapshot USB slot")
		}
	}
	c.mu.Lock()
	if c.pending != 0 || c.active != 0 {
		c.mu.Unlock()
		return errors.New("USB requests pending")
	}
	for i := s.Ports; i < len(c.ports); i++ {
		if c.ports[i].backend != nil {
			c.mu.Unlock()
			return errors.New("attached USB device outside restored port range")
		}
	}
	if s.Ports < len(c.ports) {
		c.ports = c.ports[:s.Ports]
	} else {
		for len(c.ports) < s.Ports {
			c.ports = append(c.ports, &port{})
		}
	}
	c.probed = true
	c.mu.Unlock()
	return nil
}

// SnapshotKey records the ordered topology without submitting USB requests.
func (c *Controller) SnapshotKey() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", errors.New("USB controller closed")
	}
	if c.pending != 0 || c.active != 0 {
		return "", errors.New("USB requests pending")
	}
	ports := make([]string, len(c.ports))
	for i, p := range c.ports {
		if p.backend == nil {
			continue
		}
		key := fmt.Sprintf("%T:%d", p.backend, p.speed)
		switch b := p.backend.(type) {
		case *native:
			key += fmt.Sprintf(":%04x:%04x:%q", b.info.Vendor, b.info.Product, b.info.Path)
		case interface{ SnapshotKey() (string, error) }:
			id, err := b.SnapshotKey()
			if err != nil {
				return "", fmt.Errorf("USB port %d: %w", i, err)
			}
			key += ":" + id
		}
		ports[i] = key
	}
	return fmt.Sprintf("usb:%q", ports), nil
}
