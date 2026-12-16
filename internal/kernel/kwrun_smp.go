//go:build experimental_smp && experimental_basicblock

package kernel

import (
	"fmt"

	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

type (
	kwRunFunc        = func(m *base.Module, cpu, regs int64) int32
	kwSetPgdFunc     = func(m *base.Module, cpu, pgd int64)
	kwFlushAllFunc   = func(m *base.Module, cpu int64)
	kwFlushRangeFunc = func(m *base.Module, cpu, start, end int64)
)

type guestCPU struct {
	k  *Kernel
	tr *translate.CPU
}

func takeGuestCPU(k *Kernel, m *base.Module) (*guestCPU, error) {
	if !k.cfg.BasicBlockJIT {
		return nil, nil
	}
	run, err := slotFunc[kwRunFunc](m, linuxwasm2go.KWRunSlot, "kw_run")
	if err != nil {
		return nil, err
	}
	setPgd, err := slotFunc[kwSetPgdFunc](m, linuxwasm2go.KWSetPgdSlot, "kw_set_pgd")
	if err != nil {
		return nil, err
	}
	flushAll, err := slotFunc[kwFlushAllFunc](m, linuxwasm2go.KWFlushTLBAllSlot, "kw_flush_tlb_all")
	if err != nil {
		return nil, err
	}
	flushRange, err := slotFunc[kwFlushRangeFunc](m, linuxwasm2go.KWFlushTLBRangeSlot, "kw_flush_tlb_range")
	if err != nil {
		return nil, err
	}
	epoch := uint64(linuxwasm2go.KwHostCodeEpochAddress(m))
	if m.MemSize.Load() < 8 || epoch > m.MemSize.Load()-8 {
		return nil, fmt.Errorf("kernel: BasicBlockJIT code epoch %#x is outside guest memory", epoch)
	}
	tr, err := translate.NewShared(epoch)
	if err != nil {
		return nil, fmt.Errorf("kernel: BasicBlockJIT: %w", err)
	}
	g := &guestCPU{k: k, tr: tr}
	m.T0[linuxwasm2go.KWRunSlot] = kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		return int32(tr.Run(memory(m), uint64(cpu), uint64(regs), func() uint32 {
			return uint32(run(m, cpu, regs))
		}, g.yield))
	})
	m.T0[linuxwasm2go.KWSetPgdSlot] = kwSetPgdFunc(func(m *base.Module, cpu, pgd int64) {
		setPgd(m, cpu, pgd)
		tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBAllSlot] = kwFlushAllFunc(func(m *base.Module, cpu int64) {
		flushAll(m, cpu)
		tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBRangeSlot] = kwFlushRangeFunc(func(m *base.Module, cpu, start, end int64) {
		flushRange(m, cpu, start, end)
		tr.FlushRange(uint64(start), uint64(end))
	})
	return g, nil
}
