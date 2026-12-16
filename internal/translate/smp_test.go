package translate

import (
	"encoding/binary"
	"sync/atomic"
	"testing"
	"unsafe"
)

func TestSharedCodeEpochInvalidatesBothCPUs(t *testing.T) {
	const va = 0x400000
	const epoch = 0x4000
	m := newMachine(t)
	first := m.cpu
	first.epochAddr = epoch
	t.Cleanup(func() { _ = first.Close() })

	second, err := NewShared(epoch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })

	p := m.page()
	m.mapPage(va, p, pteR|pteX)
	m.put(p, 0xd2800020, 0xd4000001) // movz x0, #1; svc #0
	for _, c := range []*CPU{first, second} {
		m.cpu = c
		m.hot(va)
		if ev := m.run(va); ev != evSyscall || m.reg(0) != 1 {
			t.Fatalf("before invalidation: event=%d, x0=%d", ev, m.reg(0))
		}
	}

	m.put(p, 0xd2800040) // movz x0, #2
	atomic.AddUint64((*uint64)(unsafe.Pointer(&m.mem[epoch])), 1)
	for _, c := range []*CPU{first, second} {
		m.cpu = c
		m.hot(va)
		if ev := m.run(va); ev != evSyscall || m.reg(0) != 2 {
			t.Fatalf("after invalidation: event=%d, x0=%d", ev, m.reg(0))
		}
	}
}

func TestSharedCPULeavesAtomicsAndBarriersToKwemu(t *testing.T) {
	m := newMachine(t)
	t.Cleanup(func() { _ = m.cpu.Close() })
	m.cpu.epochAddr = 0x4000

	const va = 0x400000
	words := []uint32{
		0xd2800020, // movz x0, #1
		0xc85ffc41, // ldaxr x1, [x2]
		0xc803fc41, // stlxr w3, x1, [x2]
		0xd5033bbf, // dmb ish
		0xd5033fdf, // isb
		0xd5033f5f, // clrex
		0xd2800040, // movz x0, #2
		0xd4000001, // svc #0
	}
	p := m.page()
	m.mapPage(va, p, pteR|pteX)
	m.put(p, words...)
	m.hot(va)
	m.hot(va + 4)

	le := binary.LittleEndian
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	le.PutUint64(m.mem[testCPU+cpuBudget:], uint64(len(words)))
	next := va + 4
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		pc := le.Uint64(m.mem[testRegs+regsPC:])
		n := le.Uint64(m.mem[testCPU+cpuBudget:])
		if pc != uint64(next) || m.reg(0) != 1 {
			t.Fatalf("fallback begins at %#x with x0=%d, want %#x with x0=1", pc, m.reg(0), next)
		}
		next += int(4 * n)
		le.PutUint64(m.mem[testRegs+regsPC:], uint64(next))
		le.PutUint64(m.mem[testCPU+cpuBudget:], 0)
		if next == va+4*len(words) {
			le.PutUint64(m.mem[testRegs:], 2)
			return evSyscall
		}
		return evBudget
	}, func() {})
	if ev != evSyscall || m.reg(0) != 2 || m.cpu.Stats().Native != 1 || m.cpu.Stats().Kwemu != len(words)-1 {
		t.Fatalf("event=%d, x0=%d, counters=%+v", ev, m.reg(0), m.cpu.Stats())
	}
}

// Directly enter a compiled block with a stale epoch or pending IRQ so
// that only the native entry poll can detect it. Try both budget modes.
func TestSharedNativeEntryPoll(t *testing.T) {
	const va = 0x400000
	const epoch = 0x4000
	m := newMachine(t)
	c := m.cpu
	t.Cleanup(func() { _ = c.Close() })
	c.epochAddr = epoch
	p := m.page()
	m.put(p, 0xd2800020, 0xd4000001) // movz x0, #1; svc #0
	m.mapPage(va, p, pteR|pteX)
	m.hot(va)
	if ev := m.run(va); ev != evSyscall {
		t.Fatalf("warm-up event %d, want syscall", ev)
	}
	b := c.lookup(testCPU, va)
	metered := c.meteredOf(b)
	if metered == nil {
		t.Fatal("missing metered translation")
	}
	// meteredOf can relocate the slice holding the normal block.
	b = c.lookup(testCPU, va)
	for _, tc := range []struct {
		name string
		fire func()
	}{
		{"epoch", func() { atomic.StoreUint64((*uint64)(unsafe.Pointer(&m.mem[epoch])), 1) }},
		{"interrupt", func() { atomic.StoreUint32((*uint32)(unsafe.Pointer(&m.mem[testIRQ])), 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binary.LittleEndian.PutUint64(m.mem[epoch:], 0)
			binary.LittleEndian.PutUint32(m.mem[testIRQ:], 0)
			tc.fire()
			for _, block := range []*block{b, metered} {
				c.st.regs[0] = 7
				left := c.arena.run(c.code(block), c.st, 8)
				if reason, pc := c.st.misc[miscReason], c.st.misc[miscPC]; reason != exitPoll || pc != uint64(c.code(block)) || c.st.regs[0] != 7 {
					t.Fatalf("metered=%v: reason=%d, pc=%#x, x0=%d", block.metered, reason, pc, c.st.regs[0])
				}
				charge := int64(block.n)
				if block.metered {
					charge = 1
				}
				if left != 8-charge {
					t.Fatalf("metered=%v: budget %d, want %d", block.metered, left, 8-charge)
				}
			}
		})
	}
}

func TestSharedVerifierRequiresEntryPoll(t *testing.T) {
	const va = 0x400000
	words := []uint32{0xd2800020, 0xd4000001}
	tr := translate(va, words, false, true, nil)
	if err := verifyMode(va, tr, len(tr.links), false, true); err != nil {
		t.Fatal(err)
	}
	plain := translateBlock(va, words)
	if err := verifyMode(va, plain, len(plain.links), false, true); err == nil {
		t.Fatal("a block without a shared poll was accepted")
	}
	tr.words[pollReturnWord-2] = word(func(a *asm) { a.adr(t1, 3) })
	if err := verifyMode(va, tr, len(tr.links), false, true); err == nil {
		t.Fatal("a shared poll with a shifted return address was accepted")
	}
}
