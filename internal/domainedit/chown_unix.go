//go:build unix

package domainedit

import (
	"os"
	"syscall"
)

// chownLike gives the new file the owner and group of the one it
// replaces (a domain file is typically root:verta 0640).
func chownLike(name, like string) {
	fi, err := os.Stat(like)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		os.Chown(name, int(st.Uid), int(st.Gid))
	}
}
