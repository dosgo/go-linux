package translate

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// withHostLSE runs f with the translation of the LSE atomics on, for
// verifying it where the host the test runs on has no LSE (verify does
// not run the code).
func withHostLSE(t *testing.T, f func()) {
	t.Helper()
	old := hostLSE
	hostLSE = true
	defer func() { hostLSE = old }()
	f()
}

// TestDecodeAtomics: the LSE read-modify-write operations (LDADD,
// LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX, LDUMIN, SWP), with
// their acquire and release forms, and CAS decode to opAtomic with
// their fields right; the rest of the LSE opc space and STADD stay
// kwemu's.
func TestDecodeAtomics(t *testing.T) {
	for _, c := range []struct {
		w          uint32
		op         op
		cas        bool
		opc        uint8
		acq, rel   bool
		size       uint32
		rm, rn, rt uint32
	}{
		{0xb8210062, opAtomic, false, 0, false, false, 2, 1, 3, 2},    // ldadd w1, w2, [x3]
		{0xf8e10062, opAtomic, false, 0, true, true, 3, 1, 3, 2},      // ldaddal x1, x2, [x3]
		{0x78210062, opAtomic, false, 0, false, false, 1, 1, 3, 2},    // ldaddh w1, w2, [x3]
		{0x38210062, opAtomic, false, 0, false, false, 0, 1, 3, 2},    // ldaddb w1, w2, [x3]
		{0xb8211062, opAtomic, false, 1, false, false, 2, 1, 3, 2},    // ldclr w1, w2, [x3]
		{0xf8212062, opAtomic, false, 2, false, false, 3, 1, 3, 2},    // ldeor x1, x2, [x3]
		{0xf8213062, opAtomic, false, 3, false, false, 3, 1, 3, 2},    // ldset x1, x2, [x3]
		{0xf8214062, opAtomic, false, 4, false, false, 3, 1, 3, 2},    // ldsmax x1, x2, [x3]
		{0xf8215062, opAtomic, false, 5, false, false, 3, 1, 3, 2},    // ldsmin x1, x2, [x3]
		{0xf8216062, opAtomic, false, 6, false, false, 3, 1, 3, 2},    // ldumax x1, x2, [x3]
		{0xf8217062, opAtomic, false, 7, false, false, 3, 1, 3, 2},    // ldumin x1, x2, [x3]
		{0xf8218062, opAtomic, false, 8, false, false, 3, 1, 3, 2},    // swp x1, x2, [x3]
		{0x38e11062, opAtomic, false, 1, true, true, 0, 1, 3, 2},      // ldclralb w1, w2, [x3]
		{0xb8612062, opAtomic, false, 2, false, true, 2, 1, 3, 2},     // ldeorl w1, w2, [x3]
		{0xb8a13062, opAtomic, false, 3, true, false, 2, 1, 3, 2},     // ldseta w1, w2, [x3]
		{0xf8e18062, opAtomic, false, 8, true, true, 3, 1, 3, 2},      // swpal x1, x2, [x3]
		{0x88a17c62, opAtomic, true, 0, false, false, 2, 1, 3, 2},     // cas w1, w2, [x3]
		{0xc8e1fc62, opAtomic, true, 0, true, true, 3, 1, 3, 2},       // casal x1, x2, [x3]
		{0x88a1fc62, opAtomic, true, 0, false, true, 2, 1, 3, 2},      // casl w1, w2, [x3]
		{0x88e17c62, opAtomic, true, 0, true, false, 2, 1, 3, 2},      // casa w1, w2, [x3]
		{0xf8300311, opAtomic, false, 0, false, false, 3, 16, 24, 17}, // ldadd x16, x17, [x24]
		{0xf82103e2, opAtomic, false, 0, false, false, 3, 1, 31, 2},   // ldadd x1, x2, [sp]
		{0xc8e1ffe2, opAtomic, true, 0, true, true, 3, 1, 31, 2},      // casal x1, x2, [sp]
		{0xf8219062, opFallback, false, 0, false, false, 0, 0, 0, 0},  // opc 9: other LSE operation
		{0xf821f062, opFallback, false, 0, false, false, 0, 0, 0, 0},  // opc 15: unallocated
	} {
		i := decode(c.w)
		if i.op != c.op {
			t.Errorf("%#08x: op %d, want %d", c.w, i.op, c.op)
			continue
		}
		if c.op != opAtomic {
			continue
		}
		got := [3]uint32{i.rm, i.rn, i.rt}
		want := [3]uint32{c.rm, c.rn, c.rt}
		if i.atomicCAS != c.cas || i.atomicOpc != c.opc || i.acquire != c.acq || i.release != c.rel || i.size != c.size || got != want {
			t.Errorf("%#08x: cas %v opc %d acq %v rel %v size %d rm/rn/rt %v; want %v %d %v %v %d %v",
				c.w, i.atomicCAS, i.atomicOpc, i.acquire, i.release, i.size, got, c.cas, c.opc, c.acq, c.rel, c.size, want)
		}
	}
}

// TestVerifyAtomics verifies blocks with the LSE read-modify-write
// operations and CAS, in all the register shapes the translator emits:
// home registers, registers in the state (whose value is loaded and the
// result stored), the zero register and sp as the base; and the
// (misaligned) stepExit's site.
func TestVerifyAtomics(t *testing.T) {
	withHostLSE(t, func() {
		const pc = 0x401000
		svc := uint32(0xd4000001)
		for _, words := range [][]uint32{
			{0xb8210062, svc}, // ldadd w1, w2, [x3]
			{0xf8e10062, svc}, // ldaddal x1, x2, [x3]
			{0x78210062, svc}, // ldaddh w1, w2, [x3]
			{0x38210062, svc}, // ldaddb w1, w2, [x3]
			{0xf8300311, svc}, // ldadd x16, x17, [x24]
			{0xf82103e2, svc}, // ldadd x1, x2, [sp]
			{0xf8211002, svc}, // ldclr x1, x2, [x0]
			{0xf8212002, svc}, // ldeor x1, x2, [x0]
			{0xf8213002, svc}, // ldset x1, x2, [x0]
			{0xf8218002, svc}, // swp x1, x2, [x0]
			{0xf8301311, svc}, // ldclr x16, x17, [x24]
			{0xf82183e2, svc}, // swp x1, x2, [sp]
			{0x88a17c62, svc}, // cas w1, w2, [x3]
			{0xc8e1fc62, svc}, // casal x1, x2, [x3]
			{0x88a1fc62, svc}, // casl w1, w2, [x3]
			{0x88bf7c02, svc}, // cas wzr, w2, [x0]
			{0xc8e1ffe2, svc}, // casal x1, x2, [sp]
			// atomic mid-block: the block goes on past it
			{0xd503201f, 0xb8210062, 0xf8300311, 0xd503201f, svc},
			// TestAtomicTranslated's block
			{0xf8210002, 0xb8230004, 0xc8a57c06, 0xc8a77c08, 0xf8300311, svc},
		} {
			tr := translateBlock(pc, words)
			if tr.n != len(words) {
				t.Fatalf("%#x: translated %d instructions, want %d", words[0], tr.n, len(words))
			}
			if err := verify(pc, tr, 0); err != nil {
				t.Errorf("%#x: %v", words[0], err)
			}
			mt := translateMetered(pc, words, false)
			if mt.n != tr.n {
				t.Fatalf("%#x: metered %d instructions, want %d", words[0], mt.n, tr.n)
			}
			if err := verify(pc, mt, 0); err != nil {
				t.Errorf("%#x metered: %v", words[0], err)
			}
			// The block runs the host's own atomic on x17 (t1): after
			// its TLB check that base is the checked host address.
			found := false
			for _, w := range tr.words {
				if w&0x3f200c00 == 0x38200000 && bits(w, 15, 12) <= 8 &&
					bits(w, 9, 5) == uint32(t1) {
					found = true
				}
				if w&0x3fa07c00 == 0x08a07c00 && bits(w, 31, 30) >= 2 && bits(w, 9, 5) == uint32(t1) {
					found = true
				}
			}
			if !found {
				t.Errorf("%#x: no host atomic on x17 in the translation: %#x", words[0], tr.words)
			}
		}
	})
}

// TestOrderedDecode: LDAR/STLR (all sizes, W and X) decode to opOrdered
// with their fields right; LDAPR and the exclusives keep their own.
func TestOrderedDecode(t *testing.T) {
	for _, c := range []struct {
		w      uint32
		op     op
		load   bool
		size   uint32
		rn, rt uint32
	}{
		{0x08dffc61, opOrdered, true, 0, 3, 1},    // ldarb w1, [x3]
		{0x48dffc61, opOrdered, true, 1, 3, 1},    // ldarh w1, [x3]
		{0x88dffc61, opOrdered, true, 2, 3, 1},    // ldar w1, [x3]
		{0xc8dffc61, opOrdered, true, 3, 3, 1},    // ldar x1, [x3]
		{0x089ffc61, opOrdered, false, 0, 3, 1},   // stlrb w1, [x3]
		{0x489ffc61, opOrdered, false, 1, 3, 1},   // stlrh w1, [x3]
		{0x889ffc61, opOrdered, false, 2, 3, 1},   // stlr w1, [x3]
		{0xc89ffc61, opOrdered, false, 3, 3, 1},   // stlr x1, [x3]
		{0xc8dfffe1, opOrdered, true, 3, 31, 1},   // ldar x1, [sp]
		{0xf8bfc061, opFallback, false, 0, 0, 0},  // ldapr x1, [x3] (ARMv8.3)
		{0xc85f7c21, opExclusive, false, 0, 0, 0}, // ldxr x1, [x3]
	} {
		i := decode(c.w)
		if i.op != c.op {
			t.Errorf("%#08x: op %d, want %d", c.w, i.op, c.op)
			continue
		}
		if c.op != opOrdered {
			continue
		}
		if i.load != c.load || i.size != c.size || i.rn != c.rn || i.rt != c.rt {
			t.Errorf("%#08x: load %v size %d rn %d rt %d; want %v %d %d %d",
				c.w, i.load, i.size, i.rn, i.rt, c.load, c.size, c.rn, c.rt)
		}
	}
}

// TestVerifyOrdered verifies blocks with LDAR and STLR in all the
// register and size shapes the translator emits: homes, state registers,
// the zero register and sp as the base.
func TestVerifyOrdered(t *testing.T) {
	const pc = 0x401000
	svc := uint32(0xd4000001)
	for _, words := range [][]uint32{
		{0xc8dffc61, svc}, // ldar x1, [x3]
		{0x08dffc61, svc}, // ldarb w1, [x3]
		{0x48dffc61, svc}, // ldarh w1, [x3]
		{0x88dffc61, svc}, // ldar w1, [x3]
		{0xc89ffc61, svc}, // stlr x1, [x3]
		{0x089ffc61, svc}, // stlrb w1, [x3]
		{0x489ffc61, svc}, // stlrh w1, [x3]
		{0x889ffc61, svc}, // stlr w1, [x3]
		{0xc8dfffe1, svc}, // ldar x1, [sp]
		{0xc89fffe1, svc}, // stlr x1, [sp]
		{0xc8dfff10, svc}, // ldar x16, [x24]
		{0xc89ffe71, svc}, // stlr x17, [x19]
		{0xc8dffc7f, svc}, // ldar xzr, [x3]
		{0xc89ffc7f, svc}, // stlr xzr, [x3]
		{0xd503201f, 0xc8dffc61, 0xc89ffc61, 0xd503201f, svc}, // mid-block
	} {
		tr := translateBlock(pc, words)
		if tr.n != len(words) {
			t.Fatalf("%#x: translated %d instructions, want %d", words[0], tr.n, len(words))
		}
		if err := verify(pc, tr, 0); err != nil {
			t.Errorf("%#x: %v", words[0], err)
		}
		mt := translateMetered(pc, words, false)
		if mt.n != tr.n {
			t.Fatalf("%#x: metered %d instructions, want %d", words[0], mt.n, tr.n)
		}
		if err := verify(pc, mt, 0); err != nil {
			t.Errorf("%#x metered: %v", words[0], err)
		}
		found := false
		for _, w := range tr.words {
			if (w&0x3ffffc00 == 0x08dffc00 || w&0x3ffffc00 == 0x089ffc00) && bits(w, 9, 5) == uint32(t1) {
				found = true
			}
		}
		if !found {
			t.Errorf("%#x: no host LDAR/STLR on x17: %#x", words[0], tr.words)
		}
	}
}

// TestOrderedTranslated runs translated LDAR and STLR on the host: the
// load returns the memory (zero-extended for W), the store writes it;
// a register in the state (x16..) and sp as base; and an unaligned
// address stepping out to Go.
func TestOrderedTranslated(t *testing.T) {
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	// Each instruction starts its own block (followed by svc), so that a
	// TLB miss at it returns to the same block, which runs translated.
	run := func(k int, insn uint32) {
		t.Helper()
		pc := uint64(va + 8*k)
		m.put(code+8*uint64(k), insn, 0xd4000001)
		m.hot(pc)
		le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
		le.PutUint64(m.mem[testRegs+regsPC:], pc)
		ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
			t.Fatalf("%#x: kwemu asked at pc %#x", insn, le.Uint64(m.mem[testRegs+regsPC:]))
			return 0
		}, func() {})
		if ev != evSyscall {
			t.Fatalf("%#x: event %d, want the syscall", insn, ev)
		}
	}
	le.PutUint64(m.mem[d:], 0x1122334455667788)
	le.PutUint64(m.mem[testRegs:], data)                    // x0
	le.PutUint64(m.mem[testRegs+8*2:], 0xaabbccddeeff0011)  // x2
	le.PutUint64(m.mem[testRegs+8*16:], 0x0102030405060708) // x16 (state)
	le.PutUint64(m.mem[testRegs+8*24:], data)               // x24 (state)
	le.PutUint64(m.mem[testRegs+8*31:], data)               // sp
	got := func(g int) uint64 { return le.Uint64(m.mem[testRegs+8*g:]) }

	run(0, 0xc8dffc01) // ldar x1, [x0]
	if got(1) != 0x1122334455667788 {
		t.Errorf("x1 (ldar) %#x, want 0x1122334455667788", got(1))
	}
	run(1, 0xc89ffc02) // stlr x2, [x0]
	if mem := le.Uint64(m.mem[d:]); mem != 0xaabbccddeeff0011 {
		t.Errorf("memory %#x, want 0xaabbccddeeff0011", mem)
	}
	run(2, 0x88dffc03) // ldar w3, [x0]
	if got(3) != 0xeeff0011 {
		t.Errorf("x3 (ldar w) %#x, want 0xeeff0011 zero-extended", got(3))
	}
	run(3, 0xc89ffc10) // stlr x16, [x0] (x16 in the state)
	if mem := le.Uint64(m.mem[d:]); mem != 0x0102030405060708 {
		t.Errorf("memory %#x, want 0x0102030405060708", mem)
	}
	run(4, 0xc8dfff11) // ldar x17, [x24] (both in the state)
	if got(17) != 0x0102030405060708 {
		t.Errorf("x17 (ldar via state) %#x, want 0x0102030405060708", got(17))
	}
	run(5, 0xc89fffe1) // stlr x1, [sp]
	if mem := le.Uint64(m.mem[d:]); mem != 0x1122334455667788 {
		t.Errorf("memory %#x (stlr [sp]), want 0x1122334455667788", mem)
	}
}

// TestOrderedUnalignedSteps: an unaligned LDAR goes to Go (stepExit).
func TestOrderedUnalignedSteps(t *testing.T) {
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	m.put(code,
		0xd503201f, // nop
		0xc8dffc01, // ldar x1, [x0] at data+1
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	m.hot(va)
	m.hot(va + 4)
	le.PutUint64(m.mem[testRegs:], data+1)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	kwemuAt := uint64(0)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		kwemuAt = le.Uint64(m.mem[testRegs+regsPC:])
		return 5
	}, func() {})
	if ev != 5 || kwemuAt != va+4 {
		t.Fatalf("event %d, kwemu at %#x; want misaligned fault at %#x", ev, kwemuAt, uint64(va+4))
	}
	if n := le.Uint64(m.mem[testCPU+cpuICount:]); n != 1 {
		t.Errorf("instructions retired %d, want 1", n)
	}
}

// TestVerifyAtomicTemplates: random blocks of the atomic templates
// (and the rest), translated and verified, with the register fields
// random: the verifier's rules for them hold on every shape.
func TestVerifyAtomicTemplates(t *testing.T) {
	withHostLSE(t, func() {
		rng := rand.New(rand.NewPCG(3, 4))
		atomicTemplates := []struct{ fixed, mask uint32 }{
			{0x38200000, 0x3f20fc00}, // ldadd, any size/A/R
			{0x38200000, 0x3f200c00}, // lse rmw, any opc and size/A/R
			{0x08a07c00, 0x3fa07c00}, // cas, any A/R
		}
		blocks := 0
		for range 20000 {
			words := make([]uint32, maxBlock)
			for j := range words {
				if rng.IntN(3) == 0 {
					tp := atomicTemplates[rng.IntN(len(atomicTemplates))]
					w := tp.fixed&tp.mask | rng.Uint32()&^tp.mask
					if tp.mask == 0x3f200c00 { // lse rmw: opc LDADD..SWP
						w = w&^0xf000 | uint32(rng.IntN(9))<<12
					}
					if tp.fixed&0x3f000000 == 0x08000000 { // cas: size W or X
						w = w&^(3<<30) | (2+uint32(rng.IntN(2)))<<30
					}
					for _, shift := range []uint{0, 5, 16} {
						if rng.IntN(3) == 0 {
							g := []uint32{16, 17, 18, 24, 25, 26, 27, 28, 29, 31}[rng.IntN(10)]
							w = w&^(31<<shift) | g<<shift
						}
					}
					words[j] = w
				} else {
					words[j] = randomWord(rng)
				}
				// No branch or SVC: the block runs on to the atomic.
				if endsBlock(decode(words[j]).op) {
					words[j] = 0xd503201f
				}
			}
			pc := rng.Uint64N(1<<36) &^ 3
			tr := blockAt(words, 0, pc)
			if tr.n == 0 {
				continue
			}
			// blockAt's translateBlock has hostLSE on, so any LSE
			// read-modify-write or CAS in the first block's instructions
			// is translated.
			blocks++
			if err := verify(pc, tr, len(tr.links)); err != nil {
				t.Fatalf("random block %#08x: %v", words[:tr.n], err)
			}
			if mt := translateMetered(pc, words[:tr.n], false); mt.n != tr.n {
				t.Fatalf("metered random block %#08x: %d instructions", words[:tr.n], mt.n)
			} else if err := verify(pc, mt, len(mt.links)); err != nil {
				t.Fatalf("metered random block %#08x: %v", words[:tr.n], err)
			}
		}
		if blocks == 0 {
			t.Fatal("no blocks")
		}
	})
}

// TestAtomicTranslated runs translated LDADD and CAS on the host: the
// old value returned, the memory changed, the acquire/release forms as
// the plain ones here; the registers in the state (x16.., sp) as the
// ones with homes; and an unaligned address stepping out to Go.
func TestAtomicTranslated(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU has no LSE atomics")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	// x0 = data
	// ldadd x1, x2, [x0]      old -> x2, mem += x1
	// ldaddal w3, x4, [x0]    old -> x4 (W, zero-extended), mem += x3 (32-bit)
	// cas x5, x6, [x0]        x5 = expected: if equal mem = x6, x5 = old
	// cas x7, x8, [x0]        x7 != mem: mem stays, x7 = old
	// ldadd x16, x17, [x24]   state registers: old -> x17, mem += x16
	// svc #0
	m.put(code,
		0xf8210002, // ldadd x1, x2, [x0]
		0xb8230004, // ldadd w3, w4, [x0]
		0xc8a57c06, // cas x5, x6, [x0]
		0xc8a77c08, // cas x7, x8, [x0]
		0xf8300311, // ldadd x16, x17, [x24]
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	m.hot(va)
	le.PutUint64(m.mem[d:], 100)
	le.PutUint64(m.mem[testRegs:], data) // x0
	// x24 = data (no home: kept in the state)
	le.PutUint64(m.mem[testRegs+8*24:], data)
	le.PutUint64(m.mem[testRegs+8*1:], 100)  // x1
	le.PutUint64(m.mem[testRegs+8*3:], 0x10) // x3
	le.PutUint64(m.mem[testRegs+8*5:], 216)  // x5: equal after the two adds
	le.PutUint64(m.mem[testRegs+8*6:], 999)  // x6
	le.PutUint64(m.mem[testRegs+8*7:], 42)   // x7: not equal
	le.PutUint64(m.mem[testRegs+8*8:], 1)    // x8
	le.PutUint64(m.mem[testRegs+8*16:], 7)   // x16 (state)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 1000)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		t.Fatalf("kwemu asked at pc %#x", le.Uint64(m.mem[testRegs+regsPC:]))
		return 0
	}, func() {})
	if ev != evSyscall {
		t.Fatalf("event %d, want the syscall", ev)
	}
	got := func(g int) uint64 { return le.Uint64(m.mem[testRegs+8*g:]) }
	if mem := le.Uint64(m.mem[d:]); mem != 999+7 {
		t.Errorf("memory %d, want 1006", mem)
	}
	if got(2) != 100 {
		t.Errorf("x2 (ldadd old) %d, want 100", got(2))
	}
	if got(4) != 200 {
		t.Errorf("x4 (ldadd w old) %d, want 200", got(4))
	}
	if got(5) != 216 {
		t.Errorf("x5 (cas old, equal) %d, want 216", got(5))
	}
	if got(8) != 1 {
		t.Errorf("x8 %d, want 1 unchanged", got(8))
	}
	if got(7) != 999 {
		t.Errorf("x7 (cas old, not equal) %d, want 999", got(7))
	}
	if got(17) != 999 {
		t.Errorf("x17 (state reg old) %d, want 999", got(17))
	}
}

// TestAtomicBitOpsTranslated runs the translated LSE bit operations
// and SWP on the host: LDCLR, LDEOR, LDSET and LDSMAX return the old
// value to Wt and apply Ws to the memory; a W instruction works on 32
// bits (zero-extending the old value, leaving the other 32 bits).
func TestAtomicBitOpsTranslated(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU has no LSE atomics")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	m.put(code,
		0xf8213002, // ldset x1, x2, [x0]
		0xf8231004, // ldclr x3, x4, [x0]
		0xf8252006, // ldeor x5, x6, [x0]
		0xf8278008, // swp x7, x8, [x0]
		0xb8e9300a, // ldsetal w9, w10, [x0]
		0xf82b400c, // ldsmax x11, x12, [x0]
		0xf8301311, // ldclr x16, x17, [x24] (state registers)
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	m.hot(va)
	le.PutUint64(m.mem[d:], 12)                            // 0b1100
	le.PutUint64(m.mem[testRegs:], data)                   // x0
	le.PutUint64(m.mem[testRegs+8*1:], 10)                 // x1 = 0b1010
	le.PutUint64(m.mem[testRegs+8*3:], 2)                  // x3 = 0b0010
	le.PutUint64(m.mem[testRegs+8*5:], 15)                 // x5 = 0b1111
	le.PutUint64(m.mem[testRegs+8*7:], 0x1122334455667788) // x7
	le.PutUint64(m.mem[testRegs+8*9:], 0x80000000)         // x9
	le.PutUint64(m.mem[testRegs+8*11:], 1)                 // x11
	le.PutUint64(m.mem[testRegs+8*16:], 0b1000)            // x16 (state)
	le.PutUint64(m.mem[testRegs+8*24:], data)              // x24 (state)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 1000)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		t.Fatalf("kwemu asked at pc %#x", le.Uint64(m.mem[testRegs+regsPC:]))
		return 0
	}, func() {})
	if ev != evSyscall {
		t.Fatalf("event %d, want the syscall", ev)
	}
	got := func(g int) uint64 { return le.Uint64(m.mem[testRegs+8*g:]) }
	if mem := le.Uint64(m.mem[d:]); mem != 0x11223344d5667780 {
		t.Errorf("memory %#x, want 0x11223344d5667780", mem)
	}
	for _, c := range []struct {
		g    int
		want uint64
		name string
	}{
		{2, 12, "x2 (ldset old)"},
		{4, 14, "x4 (ldclr old)"},
		{6, 12, "x6 (ldeor old)"},
		{8, 3, "x8 (swp old)"},
		{10, 0x55667788, "x10 (ldset w old, zero-extended)"},
		{12, 0x11223344d5667788, "x12 (ldsmax old)"},
		{17, 0x11223344d5667788, "x17 (state reg old)"},
	} {
		if v := got(c.g); v != c.want {
			t.Errorf("%s %#x, want %#x", c.name, v, c.want)
		}
	}
}

// TestAtomicWraps32: a 32-bit LDADD and CAS work on 32 bits: the old
// value returned zero-extended, the addition wrapping.
func TestAtomicWraps32(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU has no LSE atomics")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	m.put(code,
		0xb8230004, // ldadd w3, w4, [x0]
		0x88a57c06, // cas w5, w6, [x0]
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	m.hot(va)
	le.PutUint64(m.mem[d:], 0xffffffff)
	le.PutUint64(m.mem[testRegs:], data)           // x0
	le.PutUint32(m.mem[testRegs+8*3:], 2)          // x3 = 2
	le.PutUint32(m.mem[testRegs+8*5:], 1)          // x5 = 1: equal after wrap
	le.PutUint32(m.mem[testRegs+8*6:], 0x80000000) // x6
	le.PutUint64(m.mem[testCPU+cpuBudget:], 1000)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		t.Fatalf("kwemu asked at pc %#x", le.Uint64(m.mem[testRegs+regsPC:]))
		return 0
	}, func() {})
	if ev != evSyscall {
		t.Fatalf("event %d, want the syscall", ev)
	}
	if mem := le.Uint32(m.mem[d:]); mem != 0x80000000 {
		t.Errorf("memory %#x, want 0x80000000", mem)
	}
	if got := le.Uint64(m.mem[testRegs+8*4:]); got != 0xffffffff {
		t.Errorf("x4 (ldadd w old) %#x, want 0xffffffff (zero-extended)", got)
	}
	if got := le.Uint64(m.mem[testRegs+8*5:]); got != 1 {
		t.Errorf("x5 (cas w old) %#x, want 1", got)
	}
}

// TestAtomicUnalignedSteps: an LDADD at an unaligned address is left to
// Go (stepExit): the block gives back its charge from the instruction
// on, and kwemu runs it.
func TestAtomicUnalignedSteps(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU has no LSE atomics")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va, data = 0x400000, 0x600000
	code, d := m.page(), m.page()
	m.put(code,
		0xd503201f, // nop
		0xf8210002, // ldadd x1, x2, [x0] at data+1 (unaligned)
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	m.hot(va)
	m.hot(va + 4)
	le.PutUint64(m.mem[testRegs:], data+1)
	le.PutUint64(m.mem[testRegs+8*1:], 5)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	kwemuAt := uint64(0)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		kwemuAt = le.Uint64(m.mem[testRegs+regsPC:])
		return 5 // KW_EV_MISALIGNED: nothing retired
	}, func() {})
	if ev != 5 || kwemuAt != va+4 {
		t.Fatalf("event %d, kwemu at %#x; want the misaligned fault at %#x", ev, kwemuAt, uint64(va+4))
	}
	if n := le.Uint64(m.mem[testCPU+cpuICount:]); n != 1 {
		t.Errorf("instructions retired %d, want 1 (the nop)", n)
	}
}
