//go:build !experimental_smp

package kernel

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

const maxGuestCPUs = 1

func instantiateBundle(k *Kernel, size uint64) (*base.Module, error) {
	mod := linuxwasm2go.NewWithWASIReserve(k.wasi, env{}, &devices{k: k}, int(size))
	mod.MaxMem = size
	if grow := (size - linuxwasm2go.InitialMemoryBytes) / pageSize; linuxwasm2go.GrowMemory(mod, int64(grow)) < 0 {
		linuxwasm2go.ReleaseMemory(mod)
		return nil, fmt.Errorf("kernel: cannot give the guest %d bytes of memory", size)
	}
	return mod, nil
}

func (k *Kernel) stopSecondary() {}

func (*Kernel) signalHostIRQs(uint32) bool { return false }

func (*Kernel) waitOnIRQWord(*base.Module, time.Duration, bool) bool { return false }

func setHostIRQs(word []byte, bits uint32) {
	binary.LittleEndian.PutUint32(word, binary.LittleEndian.Uint32(word)|bits)
}
