//go:build !linux && !darwin && !windows

package mothtrap

func readSystemVersion() string {
	return ""
}
