//go:build !race

package scrub

// slowdown is 1 with no race detector: the tests read the full length of each text.
const slowdown = 1
