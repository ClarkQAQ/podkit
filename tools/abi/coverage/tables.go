package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

//go:embed linux-7.3.csv
var embedded []byte

var snapshot = bytes.ReplaceAll(embedded, []byte("\r\n"), []byte("\n"))

type syscall struct {
	platform       string
	number         int
	name, upstream string
}

var tables = []struct {
	platform, path, sha string
	abis                []string
}{
	{"linux/arm64", "scripts/syscall.tbl", "f09f4c97a0c72c7cc73cc17f21844dee062693ddce3d08f9213d80d6803f3b81", []string{"common", "64", "renameat", "rlimit", "memfd_secret"}},
	{"linux/amd64", "arch/x86/entry/syscalls/syscall_64.tbl", "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2", []string{"common", "64"}},
}

var header = []string{"platform", "number", "name", "upstream"}

func (s syscall) fields() []string {
	return []string{s.platform, strconv.Itoa(s.number), s.name, s.upstream}
}

func upstream(root string) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(header)
	for _, table := range tables {
		data, err := os.ReadFile(filepath.Join(root, table.path))
		if err != nil {
			return nil, err
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		if fmt.Sprintf("%x", sha256.Sum256(data)) != table.sha {
			return nil, fmt.Errorf("%s does not match Linux v7.3", table.path)
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		last := -1
		for scanner.Scan() {
			line, _, _ := strings.Cut(scanner.Text(), "#")
			f := strings.Fields(line)
			if len(f) < 3 || !slices.Contains(table.abis, f[1]) {
				continue
			}
			n, err := strconv.Atoi(f[0])
			if err != nil || n <= last {
				return nil, fmt.Errorf("%s: unexpected syscall %q", table.path, line)
			}
			last = n
			entry := "entry"
			if len(f) == 3 || f[3] == "sys_ni_syscall" || f[3] == "-" {
				entry = "stub"
			}
			w.Write(syscall{table.platform, n, f[2], entry}.fields())
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

func readSnapshot() ([]syscall, error) {
	const sha = "67371b5a350dd40b0f6eb794c063462fe0e4b0069d3ec4fdfece52386bd3bb4c"
	if fmt.Sprintf("%x", sha256.Sum256(snapshot)) != sha {
		return nil, fmt.Errorf("unexpected Linux v7.3 inventory hash")
	}
	data, err := csv.NewReader(bytes.NewReader(snapshot)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || !slices.Equal(data[0], header) {
		return nil, fmt.Errorf("invalid syscall table header")
	}
	var result []syscall
	for _, row := range data[1:] {
		n, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, err
		}
		result = append(result, syscall{row[0], n, row[2], row[3]})
	}
	return result, nil
}
