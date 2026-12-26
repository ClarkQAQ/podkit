package main

import (
	"errors"
	"fmt"
	"github.com/ClarkQAQ/podkit/tools/abi/internal/diff"
	"path/filepath"
)

func (o options) compare(arch string) error {
	g, err := diff.Read(o.out, arch)
	if err != nil {
		return err
	}
	n, err := diff.Read(o.reference, arch)
	if err != nil {
		return err
	}
	c, err := diff.Compare(g, n)
	if err != nil {
		return err
	}
	path := filepath.Join(o.out, arch+".diff.json")
	if err := writeJSON(path, c); err != nil {
		return err
	}
	fmt.Printf("%s: %d rows, %d differences (including %d local versions), %d context differences, guest=%q native=%q, %s\n",
		c.Platform, len(c.Rows), c.Differences, c.LocalVersionDifferences, c.ContextDifferences, g.Checks["kernel.release"].Value, n.Checks["kernel.release"].Value, path)
	if !c.NativeOnTarget || !c.GuestOnTarget {
		return fmt.Errorf("Linux %s target not met (guest=%t native=%t)", diff.Target, c.GuestOnTarget, c.NativeOnTarget)
	}
	if c.Differences+c.ContextDifferences > 0 {
		return errors.New("reports differ")
	}
	return nil
}
