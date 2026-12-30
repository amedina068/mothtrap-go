package mothtrap

import (
	"fmt"
	"syscall"
)

func readSystemVersion() string {
	version, err := syscall.GetVersion()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", byte(version), uint8(version>>8), version>>16)
}
