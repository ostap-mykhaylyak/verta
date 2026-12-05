//go:build !windows

package maildir

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive flock on f, waiting for it. flock locks
// belong to the open file, so they exclude other processes and other
// goroutines of this one alike; on Linux NFS they map to POSIX locks.
func lockFile(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
