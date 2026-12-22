package translate

import (
	"encoding/binary"
	"testing"
)

// TestDecodeBarriersAndCounters: DSB, DMB and ISB decode to opBarrier
// (the host runs the same barrier); hints stay opNOP; MRS of CNTFRQ_EL0
// and CNTVCT_EL0 decode to opMRS with their system register; MSR of
// them (not allowed at EL0) stays kwemu's.
func TestDecodeBarriersAndCounters(t *testing.T) {
	for _, w := range []uint32{
		0xd5033fdf, // isb
		0xd5033bbf, // dmb ish
		0xd5033ebf, // dmb ishld
		0xd5033b9f, // dsb ish
	} {
		if d := decode(w); d.op != opBarrier {
			t.Errorf("%#08x: op %d, want opBarrier", w, d.op)
		}
	}
	if d := decode(0xd503201f); d.op != opNOP {
		t.Errorf("nop: op %d, want opNOP", d.op)
	}
	for _, c := range []struct {
		w   uint32
		sys sysReg
		rt  uint32
	}{
		{0xd53be041, sysCNTVCT, 1},  // mrs x1, CNTVCT_EL0
		{0xd53be001, sysCNTFRQ, 1},  // mrs x1, CNTFRQ_EL0
		{0xd53be051, sysCNTVCT, 17}, // mrs x17, CNTVCT_EL0
		{0xd53be000, sysCNTFRQ, 0},  // mrs x0, CNTFRQ_EL0
	} {
		d := decode(c.w)
		if d.op != opMRS || d.sys != c.sys || d.rt != c.rt {
			t.Errorf("%#08x: op %d sys %d rt %d; want opMRS %d %d", c.w, d.op, d.sys, d.rt, c.sys, c.rt)
		}
	}
	if d := decode(0xd51be001); d.op != opFallback {
		t.Errorf("msr CNTFRQ_EL0: op %d, want opFallback", d.op)
	}
}

// TestVerifyBarrierAndCounters verifies blocks with the barriers in the
// middle and MRS of the counters, plain and metered.
func TestVerifyBarrierAndCounters(t *testing.T) {
	const pc = 0x401000
	words := []uint32{
		0xd5033bbf, // dmb ish
		0xd53be041, // mrs x1, CNTVCT_EL0
		0xd53be002, // mrs x2, CNTFRQ_EL0
		0xd5033fdf, // isb
		0xd53be051, // mrs x17, CNTVCT_EL0 (state register)
		0xd4000001, // svc #0
	}
	tr := translateBlock(pc, words)
	if tr.n != len(words) {
		t.Fatalf("translated %d instructions, want %d: %#x", tr.n, len(words), tr.words)
	}
	if err := verify(pc, tr, 0); err != nil {
		t.Errorf("verify: %v", err)
	}
	mt := translateMetered(pc, words, false)
	if mt.n != tr.n {
		t.Fatalf("metered %d instructions, want %d", mt.n, tr.n)
	}
	if err := verify(pc, mt, 0); err != nil {
		t.Errorf("verify metered: %v", err)
	}
	barriers, counters := 0, 0
	for _, w := range tr.words {
		if w&0xfffff09f == 0xd503309f {
			barriers++
		}
		if w&0xffffffa0 == 0xd53be000 {
			counters++
		}
	}
	if barriers != 2 || counters != 3 {
		t.Errorf("host words have %d barriers and %d counter MRS, want 2 and 3: %#x", barriers, counters, tr.words)
	}
}

// TestBarrierAndCounterTranslated runs translated DMB/ISB and MRS of
// CNTVCT_EL0 and CNTFRQ_EL0 on the host: the frequency is non-zero and
// the counter does not go backwards.
func TestBarrierAndCounterTranslated(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU is not the arm64 LSE host the runtime uses")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va = 0x400000
	code := m.page()
	m.put(code,
		0xd53be041, // mrs x1, CNTVCT_EL0
		0xd53be002, // mrs x2, CNTFRQ_EL0
		0xd5033fdf, // isb
		0xd53be043, // mrs x3, CNTVCT_EL0
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.hot(va)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		t.Fatalf("kwemu asked at pc %#x", le.Uint64(m.mem[testRegs+regsPC:]))
		return 0
	}, func() {})
	if ev != evSyscall {
		t.Fatalf("event %d, want the syscall", ev)
	}
	x1 := le.Uint64(m.mem[testRegs+8*1:])
	x2 := le.Uint64(m.mem[testRegs+8*2:])
	x3 := le.Uint64(m.mem[testRegs+8*3:])
	if x2 == 0 {
		t.Errorf("CNTFRQ_EL0 read 0")
	}
	if x3 < x1 {
		t.Errorf("CNTVCT went backwards: %d then %d", x1, x3)
	}
}

// TestBarrierInLoopTranslated runs a translated loop with ISB in it, as
// procyieldAsm has: the barrier stays in the block and the loop counts.
func TestBarrierInLoopTranslated(t *testing.T) {
	if !hostLSE {
		t.Skip("host CPU is not the arm64 LSE host the runtime uses")
	}
	le := binary.LittleEndian
	m := newMachine(t)
	const va = 0x400000
	code := m.page()
	m.put(code,
		0xd5033fdf, // isb (the block's start)
		0x91000421, // add x1, x1, #1
		0xf1000c3f, // cmp x1, #3
		0x54ffffa1, // b.ne -12 (the isb)
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.hot(va)
	le.PutUint64(m.mem[testRegs+8*1:], 0)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 10000)
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		t.Fatalf("kwemu asked at pc %#x", le.Uint64(m.mem[testRegs+regsPC:]))
		return 0
	}, func() {})
	if ev != evSyscall {
		t.Fatalf("event %d, want the syscall", ev)
	}
	if got := le.Uint64(m.mem[testRegs+8*1:]); got != 3 {
		t.Errorf("x1 %d, want 3", got)
	}
}
