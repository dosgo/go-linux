package translate

import "testing"

// TestSHA256HostCopy: the four SHA256 instructions are copied to the host
// when it implements FEAT_SHA2, and left to kwemu otherwise. Their illegal
// neighbours in the same encoding space stay with kwemu in both cases.
func TestSHA256HostCopy(t *testing.T) {
	old := hostHWCAP
	defer func() { hostHWCAP = old }()

	const (
		sha256h  = 0x5e004000 // SHA256H V0.4S, V0.4S, V0.4S
		sha256h2 = 0x5e005000 // SHA256H2
		sha256su1 = 0x5e006000 // SHA256SU1
		sha256su0 = 0x5e282800 // SHA256SU0
		sha1c     = 0x5e000000 // SHA1C (same family, not SHA256)
		illegal   = 0x5e007000 // op = 7: illegal
	)
	sha := []uint32{sha256h, sha256h2, sha256su1, sha256su0}
	others := []uint32{sha1c, illegal, 0x4e280800}

	for _, withHost := range []bool{true, false} {
		if withHost {
			hostHWCAP = hwcapSHA2
		} else {
			hostHWCAP = 0
		}
		for _, w := range sha {
			d := decode(w)
			want := opFallback
			if withHost {
				want = opCopy
			}
			if d.op != want {
				t.Errorf("hostSHA2=%v: decode(%#x).op = %v, want %v", withHost, w, d.op, want)
			}
			if withHost {
				tr := translateBlock(0x1000, []uint32{w})
				if err := verify(0x1000, tr, len(tr.links)); err != nil {
					t.Errorf("verify(%#x): %v", w, err)
				}
			}
		}
		for _, w := range others {
			if d := decode(w); d.op != opFallback {
				t.Errorf("hostSHA2=%v: decode(%#x).op = %v, want opFallback", withHost, w, d.op)
			}
		}
	}
}
