package translate

import "testing"

// TestGuestISA: the guest only advertises the extensions the translator
// runs natively on this host.
func TestGuestISA(t *testing.T) {
	old := hostHWCAP
	defer func() { hostHWCAP = old }()
	for _, tc := range []struct {
		caps uint64
		want string
	}{
		{0, "kw.isa=armv8"},
		{hwcapAtomics, "kw.isa=armv8,+atomics"},
		{hwcapSHA2, "kw.isa=armv8,+sha2"},
		{hwcapAtomics | hwcapSHA2, "kw.isa=armv8,+atomics,+sha2"},
	} {
		hostHWCAP = tc.caps
		if got := GuestISA(); got != tc.want {
			t.Errorf("hostHWCAP=%#x: GuestISA() = %q, want %q", tc.caps, got, tc.want)
		}
	}
}
