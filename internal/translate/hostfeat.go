package translate

import (
	"encoding/binary"
	"os"
	"runtime"
)

// hostHWCAP is the host's AT_HWCAP (arm64 Linux auxiliary vector), or
// hwcapAll on Apple silicon, which implements every feature below. The
// translator copies guest instructions to the host only where the host
// implements their extension: a host without it raises SIGILL.
var hostHWCAP = detectHostHWCAP()

const (
	hwcapSHA2    = 1 << 6 // HWCAP_SHA2: SHA256H, SHA256H2, SHA256SU0, SHA256SU1
	hwcapAtomics = 1 << 8 // HWCAP_ATOMICS: LDADD, CAS
	hwcapAll     = ^uint64(0)
)

// hostLSE says whether the host CPU implements the ARMv8.1 LSE
// instructions (LDADD, CAS): translated blocks run opAtomic's LDADD and
// CAS as the host's own instructions, on the guest page's host address.
// A host without them raises SIGILL on that code, so the translator
// leaves the two to kwemu there (translate stops before them, and they
// run a step at a time). It is a variable so that tests can turn the
// translation on where they only verify it.
var hostLSE = hostHWCAP&hwcapAtomics != 0

const atHWCAP = 16

// GuestISA returns the kw.isa= kernel argument that limits the guest's
// advertised CPU features to those the translator runs natively on this
// host. Everything else (aes, pmull, sha1, crc32, jscvt, sha3, sha512,
// asimddp) is left off, so guest userspace uses the base ISA's software
// routines instead of hardware instructions that fall back to kwemu one
// instruction at a time.
func GuestISA() string {
	s := "kw.isa=armv8"
	if hostHWCAP&hwcapAtomics != 0 {
		s += ",+atomics"
	}
	if hostHWCAP&hwcapSHA2 != 0 {
		s += ",+sha2"
	}
	return s
}

func detectHostHWCAP() uint64 {
	if runtime.GOARCH != "arm64" {
		return 0
	}
	if runtime.GOOS == "darwin" {
		// Every Apple silicon CPU implements ARMv8.1 and the crypto extensions.
		return hwcapAll
	}
	b, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 0
	}
	for i := 0; i+16 <= len(b); i += 16 {
		k := binary.LittleEndian.Uint64(b[i:])
		if k == 0 {
			break
		}
		if k == atHWCAP {
			return binary.LittleEndian.Uint64(b[i+8:])
		}
	}
	return 0
}
