package linux

import "strings"

// EnableUserSwitch lets root entrypoints and package installers drop to a
// service account in the guest. It does not affect the host process.
func (c *Command) EnableUserSwitch() {
	user, _, _ := strings.Cut(c.User, ":")
	if user == "" || user == "root" || user == "0" {
		c.Capabilities |= 1<<capSetUID | 1<<capSetGID
		// Some download helpers apply Landlock before dropping their IDs.
		c.NoNewPrivs = true
	}
}
