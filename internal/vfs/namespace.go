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

func (f *FS) DropView(id uint64) {
	if id == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.views, id)
	f.discardTempRoots()
}
