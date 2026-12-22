//go:build ((darwin && !ios) || linux || android) && arm64 && !race

package jit

const raceEnabled = false
