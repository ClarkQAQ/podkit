package vfs

// A mount namespace copies mount points but retains the backing inodes.
func (f *FS) CloneMounts(id uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	view := &FS{volume: f.volume, namespace: id}
	for _, m := range f.guests {
		copy := *m
		view.guests = append(view.guests, &copy)
	}
	f.views[id] = view
}

func (f *FS) View(id uint64) *FS {
	if id == f.namespace {
		return f
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.views[id]
}
func (n *Node) MountNamespace() uint64 { return n.fs.namespace }

// MountIdentity preserves the mount of an open node across overmounts and
// detaches. The backing path identifies built-in mounts on the disk root.
func (n *Node) MountIdentity() (id uint64, backing string) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.guest != nil {
		id = n.guest.ID
	}
	return id, n.name
}

func (f *FS) DropView(id uint64) {
	if id == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.views, id)
	f.discardTempRoots()
}
