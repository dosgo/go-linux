//go:build experimental_smp && experimental_basicblock

package kernel

import (
	"fmt"
	"strings"

	"github.com/goccy/go-linux/internal/translate"
)

// BBStatsText reports each vCPU's BasicBlockJIT translator counters as text
// lines (diagnostics for tuning the translator).
func (k *Kernel) BBStatsText() string {
	var b strings.Builder
	add := func(i int, tr *translate.CPU) {
		if tr == nil {
			return
		}
		s := tr.Stats()
		fmt.Fprintf(&b, "cpu%d translated=%d insns=%d codeKB=%d native=%d kwemu=%d refused=%d misses=%d revalidated=%d dropped=%d resets=%d flushAll=%d flushRange=%d lookups=%d jumpMiss=%d hot=%s\n",
			i, s.Translated, s.GuestInsns, s.CodeBytes/1024, s.Native, s.Kwemu, s.Refused, s.Misses, s.Revalidated, s.Dropped, s.Resets, s.FlushAlls, s.FlushRanges, s.Lookups, s.JumpMisses, tr.HotSamples())
	}
	if k.cpu != nil {
		add(0, k.cpu.tr)
	}
	for i, sc := range k.secondaries {
		if sc != nil && sc.cpu != nil {
			add(i+1, sc.cpu.tr)
		}
	}
	if b.Len() == 0 {
		fmt.Fprintf(&b, "debug cfgBasicBlock=%v cpuNil=%v secondaries=%d cfgJIT=%v\n", k.cfg.BasicBlockJIT, k.cpu == nil, len(k.secondaries), k.cfg.JIT)
	}
	return b.String()
}
