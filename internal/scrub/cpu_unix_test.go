//go:build linux || darwin

package scrub

import (
	"syscall"
	"time"
)

// processorTime is the processor time of this process. Other programs do not change it.
func processorTime() time.Duration {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return 0
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
