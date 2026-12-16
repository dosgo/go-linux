//go:build !experimental_smp

package kernel

import (
	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// The guest CPU's functions kw_run, kw_set_pgd, kw_flush_tlb_all and
// kw_flush_tlb_range call through entries of the kernel's function
// table (linuxwasm2go.KWRunSlot and the others), which the bundle's
// builder adds (linux-wasm's cmd/kwslots) and fills with kwemu's own.
// The host takes those entries: with Config.BasicBlockJIT (where package
// translate runs) kw_run runs the guest's code translated to host code,
// and the flushes reach the translator's TLB; otherwise every call goes
// to kwemu.

// The types of the functions in the table. Link-time optimisation of
// the uniprocessor kernel folded the one struct kw_cpu into kw_set_pgd
// (pgd) and kw_flush_tlb_all (no parameter).
type (
	kwRunFunc        = func(m *base.Module, cpu, regs int64) int32
	kwSetPgdFunc     = func(m *base.Module, pgd int64)
	kwFlushAllFunc   = func(m *base.Module)
	kwFlushRangeFunc = func(m *base.Module, cpu, start, end int64)
)

// guestCPU is the host's side of the guest CPU's functions.
type guestCPU struct {
	k          *Kernel
	tr         *translate.CPU
	run        kwRunFunc
	setPgd     kwSetPgdFunc
	flushAll   kwFlushAllFunc
	flushRange kwFlushRangeFunc
}

// takeGuestCPU puts the host's functions into the slots of m's table.
func takeGuestCPU(k *Kernel, m *base.Module) (*guestCPU, error) {
	g := &guestCPU{k: k}
	var err error
	if g.run, err = slotFunc[kwRunFunc](m, linuxwasm2go.KWRunSlot, "kw_run"); err != nil {
		return nil, err
	}
	if g.setPgd, err = slotFunc[kwSetPgdFunc](m, linuxwasm2go.KWSetPgdSlot, "kw_set_pgd"); err != nil {
		return nil, err
	}
	if g.flushAll, err = slotFunc[kwFlushAllFunc](m, linuxwasm2go.KWFlushTLBAllSlot, "kw_flush_tlb_all"); err != nil {
		return nil, err
	}
	if g.flushRange, err = slotFunc[kwFlushRangeFunc](m, linuxwasm2go.KWFlushTLBRangeSlot, "kw_flush_tlb_range"); err != nil {
		return nil, err
	}
	if k.cfg.BasicBlockJIT {
		if tr, err := translate.New(); err == nil {
			g.tr = tr
		}
	}
	if g.tr == nil {
		// kwemu does it all.
		return g, nil
	}
	m.T0[linuxwasm2go.KWRunSlot] = kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		return int32(g.tr.Run(memory(m), uint64(cpu), uint64(regs), func() uint32 {
			return uint32(g.run(m, cpu, regs))
		}, g.yield))
	})
	m.T0[linuxwasm2go.KWSetPgdSlot] = kwSetPgdFunc(func(m *base.Module, pgd int64) {
		g.setPgd(m, pgd)
		g.tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBAllSlot] = kwFlushAllFunc(func(m *base.Module) {
		g.flushAll(m)
		g.tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBRangeSlot] = kwFlushRangeFunc(func(m *base.Module, cpu, start, end int64) {
		g.flushRange(m, cpu, start, end)
		g.tr.FlushRange(uint64(start), uint64(end))
	})
	return g, nil
}
