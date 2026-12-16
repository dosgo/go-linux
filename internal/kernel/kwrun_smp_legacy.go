//go:build experimental_smp && !experimental_basicblock

package kernel

import (
	"errors"

	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go/base"
)

type guestCPU struct{}

func takeGuestCPU(k *Kernel, _ *base.Module) (*guestCPU, error) {
	if k.cfg.BasicBlockJIT {
		return nil, errors.New("kernel: this SMP bundle lacks the BasicBlockJIT entry points")
	}
	return nil, nil
}

func (*guestCPU) release()                      {}
func (*Kernel) TranslateStats() translate.Stats { return translate.Stats{} }
