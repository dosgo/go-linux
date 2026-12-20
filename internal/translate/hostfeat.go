package translate

import (
	"encoding/binary"
	"os"
	"runtime"
)

// hostLSE says whether the host CPU implements the ARMv8.1 LSE
// instructions (LDADD, CAS): translated blocks run opAtomic's LDADD and
// CAS as the host's own instructions, on the guest page's host address.
// A host without them raises SIGILL on that code, so the translator
// leaves the two to kwemu there (translate stops before them, and they
// run a step at a time). It is a variable so that tests can turn the
// translation on where they only verify it.
var hostLSE = detectHostLSE()

// hwcapAtomics is HWCAP_ATOMICS in the arm64 Linux auxiliary vector
// (bit 8 of AT_HWCAP).
const hwcapAtomics = 1 << 8

const atHWCAP = 16

func detectHostLSE() bool {
	if runtime.GOARCH != "arm64" {
		return false
	}
	if runtime.GOOS == "darwin" {
		// Every Apple silicon CPU implements ARMv8.1 and its LSE atomics.
		return true
	}
	b, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return false
	}
	for i := 0; i+16 <= len(b); i += 16 {
		k := binary.LittleEndian.Uint64(b[i:])
		if k == 0 {
			break
		}
		if k == atHWCAP {
			return binary.LittleEndian.Uint64(b[i+8:])&hwcapAtomics != 0
		}
	}
	return false
}
