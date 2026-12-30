package mothtrap

func readSystemVersion() string {
	return readText("/proc/sys/kernel/osrelease", 256)
}
