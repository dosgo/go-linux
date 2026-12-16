//go:build !experimental_smp || experimental_basicblock

package kernel

import (
	"fmt"

	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go/base"
)

// slotFunc returns the function in slot of m's table as a T.
func slotFunc[T any](m *base.Module, slot int, name string) (T, error) {
	var zero T
	if slot < 0 || slot >= len(m.T0) {
		return zero, fmt.Errorf("kernel: %s's slot %d is past the function table (%d entries)", name, slot, len(m.T0))
	}
	f, ok := m.T0[slot].(T)
	if !ok {
		return zero, fmt.Errorf("kernel: table entry %d holds %T, not %s", slot, m.T0[slot], name)
	}
	return f, nil
}

// release gives back the translator's code memory, once no task runs.
func (g *guestCPU) release() {
	if g != nil && g.tr != nil {
		g.tr.Close() //nolint:errcheck // an unmap that fails leaves address space, nothing to do about it
	}
}

// yield runs between stretches of translated code: a kernel that has
// ended (Close) unwinds the stack here.
func (g *guestCPU) yield() {
	if g.k.exited() {
		panic(stackDropped{})
	}
}

// TranslateStats returns the translator's counters (zero without it).
// The kernel's tasks update them while it runs: read them after Close.
func (k *Kernel) TranslateStats() translate.Stats {
	if k.cpu == nil || k.cpu.tr == nil {
		return translate.Stats{}
	}
	return k.cpu.tr.Stats()
}
