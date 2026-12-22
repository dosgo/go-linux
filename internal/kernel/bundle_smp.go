//go:build experimental_smp

package kernel

import (
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

const maxGuestCPUs = 6

func instantiateBundle(k *Kernel, size uint64) (*base.Module, error) {
	k.secondaries = make([]*secondaryCPU, k.cfg.CPUs-1)
	// Allocate directly in the runtime's guarded mapping. Giving the
	// constructor a Go-heap slice would copy the entire guest RAM into one.
	if size > maxMemoryBytes {
		return nil, fmt.Errorf("kernel: SMP memory %d exceeds limit %d", size, uint64(maxMemoryBytes))
	}
	owner := &base.Module{Threads: &base.ThreadPool{}, MemSize: &atomic.Uint64{}}
	// A memory64 bundle gives each instance the limit of its own MaxMem
	// (linearMemoryInstanceLimit): without it the reservation would be
	// just the guard and not one byte of memory would be committed.
	owner.MaxMem = size
	mem, err := base.AdoptLinearMemory(owner, size, size)
	if err != nil {
		return nil, err
	}
	defer func() {
		if owner != nil {
			base.ReleaseMemory(owner)
		}
	}()
	mod := linuxwasm2go.NewWithMemory(k.wasi, env{}, &devices{k: k}, mem, size)
	mod.Threads = owner.Threads
	mod.MemReserve = owner.MemReserve
	owner = nil // The primary module now owns the mapping and its cleanup.
	return mod, nil
}

func (d *devices) Wasm_cpu_count(*base.Module) int32 { return int32(d.k.cfg.CPUs) }

func (d *devices) Wasm_init_flag(*base.Module) int64 { return linuxwasm2go.SMPInitFlagAddress }

func (d *devices) Wasm_stack_drop(_ *base.Module, task int64) {
	d.scheduler().dropTask(task)
}

func (d *devices) Wasm_cpu_start(m *base.Module, cpu int32, idle int64) int32 {
	const enosys = -38
	k := d.k
	k.starting.Lock()
	defer k.starting.Unlock()
	if m != k.mod || cpu < 1 || int(cpu) >= k.cfg.CPUs || k.secondaries[cpu-1] != nil || k.exited() {
		return enosys
	}
	flag := (*uint32)(unsafe.Pointer(&m.Memory[linuxwasm2go.SMPInitFlagAddress]))
	if atomic.LoadUint32(flag) != 2 {
		return enosys
	}

	t := newTasks(k)
	host := newJITHost(k)
	mod := linuxwasm2go.NewWithMemory(newWASI(k), env{}, &devices{k: k, tasks: t, jit: host}, m.Memory, m.MemSize.Load())
	// Each CPU owns its own globals, table and step budget. Atomics on
	// the shared memory must use the same wait queue and memory size.
	mod.MemMu = m.MemMu
	mod.MemSize = m.MemSize
	mod.Threads = m.Threads
	cpuHost, err := takeGuestCPU(k, mod)
	if err != nil {
		k.fail(fmt.Errorf("kernel: CPU %d: %w", cpu, err))
		return enosys
	}
	base.RegisterHostAgent(m)
	k.secondaries[cpu-1] = &secondaryCPU{mod: mod, tasks: t, jit: host, cpu: cpuHost}
	t.spawn(func() { linuxwasm2go.KwSecondaryEntry(mod, idle) })
	return 0
}

func (k *Kernel) stopSecondary() {
	for _, cpu := range k.secondaries {
		if cpu != nil {
			cpu.mod.Interrupt()
		}
	}
	// An interrupt is checked when generated code runs. Unpark a CPU
	// waiting in memory.atomic.wait so it can unwind as well.
	base.StopAgents(k.mod, stackDropped{})
}

// signalHostIRQs writes the same word that guest CPUs use for IPIs.
func (k *Kernel) signalHostIRQs(bits uint32) bool {
	k.irqMu.Lock()
	defer k.irqMu.Unlock()
	m := k.mod
	if m == nil || k.exited() {
		return false
	}
	addr := linuxwasm2go.WasmHostIrqs(m)
	setHostIRQs(m.Memory[addr:], bits)
	base.AtomicNotify_m64(m, addr, 0, 1)
	return true
}

func (k *Kernel) waitOnIRQWord(m *base.Module, duration time.Duration, bounded bool) bool {
	if m != k.mod {
		return false
	}
	if !bounded {
		duration = time.Minute
	}
	if duration > 0 {
		addr := linuxwasm2go.WasmHostIrqs(m)
		base.AtomicWait32_m64(m, addr, 0, 0, duration.Nanoseconds())
	}
	return true
}

func setHostIRQs(word []byte, bits uint32) {
	atomic.OrUint32((*uint32)(unsafe.Pointer(&word[0])), bits)
}
