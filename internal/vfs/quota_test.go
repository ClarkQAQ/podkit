package vfs

import (
	"errors"
	"sync"
	"syscall"
	"testing"
)

func quotaVolume(t *testing.T) (*FS, *Node) {
	t.Helper()
	f := New()
	t.Cleanup(func() { f.Close() })
	check(t, f.Mkdir("/mnt", 0755))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 0755, QuotaTypes: 3}))
	n, err := f.OpenAs("/mnt/f", oCreate|2, 0600, 8, 9)
	check(t, err)
	return f, n
}

func checkUsage(t *testing.T, n *Node, kind, id uint32, bytes, inodes uint64) {
	t.Helper()
	q, _, err := n.GetQuota(kind, id, false)
	check(t, err)
	if q.Space.Used != bytes || q.Inodes.Used != inodes {
		t.Fatalf("type %d id %d got %d bytes and %d inodes, want %d and %d", kind, id, q.Space.Used, q.Inodes.Used, bytes, inodes)
	}
}

func TestQuotaStorage(t *testing.T) {
	f, n := quotaVolume(t)
	check(t, n.SetQuota(0, 8, 1, Quota{Space: QuotaLimit{Hard: 4 * pageSize}}))
	check(t, n.Preallocate(pageSize, 3*pageSize, true, false))
	check(t, n.Preallocate(2*pageSize, 4*pageSize, true, false))
	if n.Stat().Size != 0 || len(n.inode.pages) != 0 {
		t.Fatal("KEEP_SIZE materialized blocks")
	}
	if err := n.Preallocate(0, 5*pageSize, false, false); !errors.Is(err, syscall.EDQUOT) {
		t.Fatal(err)
	}
	checkUsage(t, n, 0, 8, 3*pageSize, 1)
	written, err := n.WriteAt(make([]byte, 5*pageSize), 1)
	if written != 4*pageSize-1 || !errors.Is(err, syscall.EDQUOT) {
		t.Fatalf("overlapping reservation short write got %d, %v", written, err)
	}
	check(t, n.PunchHole(1, 3*pageSize))
	checkUsage(t, n, 0, 8, 2*pageSize, 1)
	check(t, n.Truncate(2*pageSize))
	checkUsage(t, n, 0, 8, pageSize, 1)
	check(t, n.Preallocate(1<<40, (1<<40)+1, true, false))
	checkUsage(t, n, 1, 9, 2*pageSize, 1)
	check(t, f.Mkdir("/other", 0755))
	check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/mnt", Target: "/other"}))
	f.CloneMounts(7)
	img, err := f.Snapshot()
	check(t, err)
	r, err := Restore(img)
	check(t, err)
	defer r.Close()
	a, err := r.View(7).Open("/other/f", 2, 0)
	check(t, err)
	defer a.Close()
	b, err := r.Open("/mnt/f", 2, 0)
	check(t, err)
	defer b.Close()
	checkUsage(t, a, 0, 8, 2*pageSize, 1)
	check(t, a.Preallocate(1<<40, (1<<40)+3*pageSize, true, false))
	checkUsage(t, b, 0, 8, 4*pageSize, 1)
	if _, err := b.WriteAt([]byte{1}, pageSize); !errors.Is(err, syscall.EDQUOT) {
		t.Fatalf("write through another mount: %v", err)
	}
}

func TestQuotaTransfer(t *testing.T) {
	f, n := quotaVolume(t)
	_, err := n.WriteAt([]byte{1}, 0)
	check(t, err)
	check(t, n.SetQuota(1, 12, 1, Quota{Space: QuotaLimit{Hard: 1}}))
	if err := n.Chown(11, 12); !errors.Is(err, syscall.EDQUOT) {
		t.Fatal(err)
	}
	checkUsage(t, n, 0, 8, pageSize, 1)
	checkUsage(t, n, 0, 11, 0, 0)
	check(t, n.Chown(11, -1))
	checkUsage(t, n, 0, 8, 0, 0)
	checkUsage(t, n, 0, 11, pageSize, 1)
	checkUsage(t, n, 1, 9, pageSize, 1)
	check(t, f.Remove("/mnt/f", false))
	check(t, f.UnmountGuest("/mnt", true))
	checkUsage(t, n, 0, 11, pageSize, 1)
	check(t, n.Close())
	if len(f.files) != 2 {
		t.Fatal("detached root retained after last close")
	}
}

func TestQuotaConcurrentAllocations(t *testing.T) {
	_, n := quotaVolume(t)
	check(t, n.SetQuota(1, 9, 1, Quota{Space: QuotaLimit{Hard: 8 * pageSize}}))
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			_, err := n.WriteAt([]byte{1}, int64(i)*pageSize)
			if err != nil && !errors.Is(err, syscall.EDQUOT) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	checkUsage(t, n, 0, 8, 8*pageSize, 1)
	checkUsage(t, n, 1, 9, 8*pageSize, 1)
	if len(n.inode.pages) != 8 {
		t.Fatal("admission and page allocation diverged")
	}
}

func TestQuotaZeroLengthTruncate(t *testing.T) {
	f, n := quotaVolume(t)
	for _, open := range []bool{false, true} {
		check(t, n.Preallocate(pageSize, 2*pageSize, true, false))
		checkUsage(t, n, 0, 8, pageSize, 1)
		if open {
			q, err := f.Open("/mnt/f", oTrunc|2, 0)
			check(t, err)
			check(t, q.Close())
		} else {
			check(t, n.Truncate(0))
		}
		checkUsage(t, n, 0, 8, 0, 1)
	}
}
