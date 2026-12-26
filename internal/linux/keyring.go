package linux

import (
	"fmt"
	"slices"
	"time"
)

type keyStore struct {
	Next  int32
	Items map[int32]*guestKey
	Users map[[2]int64]int32
}

type guestKey struct {
	ID                int32
	Kind, Description string
	UID, GID, Perm    uint32
	Payload           []byte
	Links             []int32
	Expires           time.Duration
	Revoked           bool
}

func (t *task) newKey(kind, name string) *guestKey {
	if t.keys.Items == nil {
		t.keys.Items = make(map[int32]*guestKey)
		t.keys.Users = make(map[[2]int64]int32)
	}
	t.keys.Next++
	k := &guestKey{ID: t.keys.Next, Kind: kind, Description: name, UID: t.UID, GID: t.GID, Perm: 0x3f010000}
	t.keys.Items[k.ID] = k
	return k
}

func (t *task) userRing(uid uint32, spec int32) *guestKey {
	index := [2]int64{int64(uid), int64(spec)}
	if k := t.keys.Items[t.keys.Users[index]]; k != nil && !k.Revoked {
		return k
	}
	prefix := map[int32]string{-4: "_uid.", -5: "_uid_ses.", -6: "_persistent."}[spec]
	k := t.newKey("keyring", fmt.Sprint(prefix, uid))
	k.UID = uid
	t.keys.Users[index] = k.ID
	if spec == -5 {
		k.Links = []int32{t.userRing(uid, -4).ID}
	}
	return k
}

func (t *task) lookupKey(id int32, create bool) (*guestKey, int64) {
	switch id {
	case -1:
		if t.ThreadKeyring == 0 && create {
			t.ThreadKeyring = t.newKey("keyring", "_tid").ID
		}
		id = t.ThreadKeyring
	case -2:
		if t.ProcessKeyring == 0 && create {
			t.ProcessKeyring = t.newKey("keyring", "_pid").ID
			for _, thread := range t.tasks {
				if thread.Group == t.Group {
					thread.ProcessKeyring = t.ProcessKeyring
				}
			}
		}
		id = t.ProcessKeyring
	case -3:
		if t.SessionKeyring == 0 {
			if create {
				t.SessionKeyring = t.newKey("keyring", "_ses").ID
			} else {
				t.SessionKeyring = t.userRing(t.UID, -5).ID
			}
		}
		id = t.SessionKeyring
	case -4, -5:
		return t.userRing(t.UID, id), 0
	case -6:
		return nil, -22
	}
	k := t.keys.Items[id]
	if k == nil {
		return nil, -126
	}
	if k.Revoked {
		return nil, -128
	}
	if k.Expires != 0 && time.Since(t.started) >= k.Expires {
		return nil, -127
	}
	return k, 0
}

func (t *task) searchKey(root *guestKey, kind, name string, matchID int32) *guestKey {
	stack := []*guestKey{root}
	seen := make(map[int32]bool)
	for len(stack) != 0 {
		k := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if k.ID == matchID || k.Kind == kind && k.Description == name {
			return k
		}
		if seen[k.ID] {
			continue
		}
		seen[k.ID] = true
		for _, id := range k.Links {
			if child, err := t.lookupKey(id, false); err == 0 {
				stack = append(stack, child)
			}
		}
	}
	return nil
}

func (t *task) linkKey(k, ring *guestKey, exclusive bool) int64 {
	if ring.Kind != "keyring" {
		return -20
	}
	if k.Kind == "keyring" && t.searchKey(k, "", "", ring.ID) != nil {
		return -35
	}
	for i, id := range ring.Links {
		if old := t.keys.Items[id]; old != nil && old.Kind == k.Kind && old.Description == k.Description {
			if exclusive {
				return -17
			}
			ring.Links[i] = k.ID
			return 0
		}
	}
	ring.Links = append(ring.Links, k.ID)
	return 0
}

func (t *task) returnKey(k *guestKey, dest uint64) int64 {
	if k == nil {
		return -126
	}
	if dest != 0 {
		ring, err := t.lookupKey(int32(dest), true)
		if err != 0 {
			return err
		}
		if err = t.linkKey(k, ring, false); err != 0 {
			return err
		}
	}
	return int64(k.ID)
}

func (t *task) keyName(kindptr, nameptr uint64) (string, string, int64) {
	kind, ok := t.String(kindptr)
	if !ok {
		return "", "", -14
	}
	name, ok := t.String(nameptr)
	if !ok {
		return "", "", -14
	}
	if len(name) >= 4096 || name == "" && kind != "keyring" {
		return "", "", -22
	}
	switch kind {
	case "user", "keyring", "logon", "big_key":
		return kind, name, 0
	}
	return "", "", -19
}

func (t *task) keyData(kind string, ptr, n uint64) ([]byte, int64) {
	if kind == "keyring" {
		if n != 0 {
			return nil, -22
		}
		return nil, 0
	}
	if n == 0 || n >= 1<<20 || kind != "big_key" && n > 32767 {
		return nil, -22
	}
	data := make([]byte, n)
	if !t.Read(ptr, data) {
		return nil, -14
	}
	return data, 0
}

func (t *task) addOrRequestKey(num, a, b, c, d, e uint64) int64 {
	kind, name, err := t.keyName(a, b)
	if err != 0 {
		return err
	}
	if num == 218 {
		for _, spec := range []int32{-1, -2, -3} {
			if ring, err := t.lookupKey(spec, false); err == 0 {
				if k := t.searchKey(ring, kind, name, 0); k != nil {
					return t.returnKey(k, d)
				}
			}
		}
		return -126
	}
	data, err := t.keyData(kind, c, d)
	if err != 0 {
		return err
	}
	ring, err := t.lookupKey(int32(e), true)
	if err != 0 {
		return err
	}
	if ring.Kind != "keyring" {
		return -20
	}
	for _, id := range ring.Links {
		if k, err := t.lookupKey(id, false); err == 0 && k.Kind == kind && k.Description == name && kind != "keyring" {
			k.Payload = data
			return int64(k.ID)
		}
	}
	k := t.newKey(kind, name)
	k.Payload = data
	return t.returnKey(k, e)
}

func (t *task) keyOutput(ptr, size uint64, data []byte) int64 {
	if ptr != 0 && size >= uint64(len(data)) && !t.Write(ptr, data) {
		return -14
	}
	return int64(len(data))
}

func (t *task) keyctl(op, a, b, c, d uint64) int64 {
	switch op {
	case 1: // KEYCTL_JOIN_SESSION_KEYRING
		name := "_ses"
		if a != 0 {
			var ok bool
			name, ok = t.String(a)
			if !ok {
				return -14
			}
			for _, k := range t.keys.Items {
				if k.Kind == "keyring" && k.Description == name && k.UID == t.UID && !k.Revoked {
					t.SessionKeyring = k.ID
					return int64(k.ID)
				}
			}
		}
		t.SessionKeyring = t.newKey("keyring", name).ID
		return int64(t.SessionKeyring)
	case 14:
		old := t.RequestKeyring
		if int32(a) < -1 || int32(a) > 7 {
			return -22
		}
		if int32(a) != -1 {
			t.RequestKeyring = int32(a)
		}
		return int64(old)
	case 18:
		parent := t.tasks[t.Parent]
		if parent == nil {
			return -1
		}
		parent.SessionKeyring = t.SessionKeyring
		return 0
	case 22:
		uid := uint32(a)
		if int32(a) == -1 {
			uid = t.UID
		}
		return t.returnKey(t.userRing(uid, -6), b)
	case 31: // KEYCTL_CAPABILITIES
		caps := [256]byte{0xb3, 0}
		for b > 0 {
			n := min(b, uint64(len(caps)))
			if !t.Write(a, caps[:n]) {
				return -14
			}
			caps[0] = 0
			a, b = a+n, b-n
		}
		return 2
	}
	k, err := t.lookupKey(int32(a), op == 0 && b != 0 || op == 7)
	if err != 0 {
		return err
	}
	switch op {
	case 0:
		return int64(k.ID)
	case 2:
		if k.Kind == "keyring" {
			return -95
		}
		data, err := t.keyData(k.Kind, b, c)
		if err != 0 {
			return err
		}
		k.Payload = data
	case 3:
		k.Revoked = true
		k.Links, k.Payload = nil, nil
	case 4:
		if int32(b) != -1 {
			k.UID = uint32(b)
		}
		if int32(c) != -1 {
			k.GID = uint32(c)
		}
	case 5:
		if b&^uint64(0x3f3f3f3f) != 0 {
			return -22
		}
		k.Perm = uint32(b)
	case 6:
		desc := fmt.Sprintf("%s;%d;%d;%08x;%s\x00", k.Kind, k.UID, k.GID, k.Perm, k.Description)
		return t.keyOutput(b, c, []byte(desc))
	case 7:
		if k.Kind != "keyring" {
			return -20
		}
		k.Links = nil
	case 8, 9, 30:
		ring, err := t.lookupKey(int32(b), op == 8)
		if err != 0 {
			return err
		}
		if op == 8 {
			return t.linkKey(k, ring, false)
		}
		if ring.Kind != "keyring" {
			return -20
		}
		index := slices.Index(ring.Links, k.ID)
		if index < 0 {
			return -2
		}
		if op == 30 {
			if d&^1 != 0 {
				return -22
			}
			dest, err := t.lookupKey(int32(c), true)
			if err != 0 {
				return err
			}
			if dest == ring {
				return 0
			}
			if err = t.linkKey(k, dest, d != 0); err != 0 {
				return err
			}
		}
		ring.Links = slices.Delete(ring.Links, index, index+1)
	case 10:
		if k.Kind != "keyring" {
			return -20
		}
		kind, name, err := t.keyName(b, c)
		if err != 0 {
			return err
		}
		return t.returnKey(t.searchKey(k, kind, name, 0), d)
	case 11:
		if k.Kind == "logon" {
			return -13
		}
		data := k.Payload
		if k.Kind == "keyring" {
			if b != 0 && c&3 != 0 {
				return -22
			}
			data = make([]byte, len(k.Links)*4)
			for i, id := range k.Links {
				le.PutUint32(data[4*i:], uint32(id))
			}
		}
		return t.keyOutput(b, c, data)
	case 15:
		k.Expires = 0
		if uint32(b) != 0 {
			k.Expires = addDuration(time.Since(t.started), time.Duration(uint32(b))*time.Second)
		}
	case 17:
		return t.keyOutput(b, c, []byte{0})
	case 21:
		delete(t.keys.Items, k.ID)
		for _, ring := range t.keys.Items {
			if i := slices.Index(ring.Links, k.ID); i >= 0 {
				ring.Links = slices.Delete(ring.Links, i, i+1)
			}
		}
	default:
		return -95
	}
	return 0
}
