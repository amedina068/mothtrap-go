package mothtrap

import "syscall"

func readSystemVersion() string {
	version, err := syscall.Sysctl("kern.osrelease")
	if err != nil {
		return ""
	}
	return version
}
