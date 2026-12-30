//go:build !linux && !darwin

package scrub

import "time"

var start = time.Now()

// processorTime is the usual time, because this system has no simple call for the time of the processor.
func processorTime() time.Duration { return time.Since(start) }
