//go:build !linux

package retention

import (
	"os"
	"time"
)

// changeTime is not read off Linux: the modification time alone decides.
func changeTime(os.FileInfo) (time.Time, bool) { return time.Time{}, false }
