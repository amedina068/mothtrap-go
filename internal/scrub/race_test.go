//go:build race

package scrub

// slowdown makes the long texts of the tests shorter. The race detector makes the rules about ten times slower,
// and the time of a long text does not tell about races.
const slowdown = 10
