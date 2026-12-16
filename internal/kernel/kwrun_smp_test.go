//go:build experimental_smp && experimental_basicblock

package kernel

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-linux/internal/translate"
)

func TestSMPBasicBlockJITRunsOnMultipleCPUs(t *testing.T) {
	if err := translate.Available(); err != nil {
		t.Skip(err)
	}
	for _, cpus := range []int{2, 4, 6} {
		t.Run(fmt.Sprint(cpus), func(t *testing.T) {
			out := &lockedBuffer{}
			k := newKernel(t, Config{CPUs: cpus, MemoryBytes: 256 << 20, Console: out, BasicBlockJIT: true})
			k.Input([]byte(fmt.Sprintf("cat /sys/devices/system/cpu/online; for n in $(seq %d); do (i=0; s=0; while [ $i -lt 6000 ]; do s=$((s+i%%3)); i=$((i+1)); done; echo sum=$s) & done; wait; poweroff -f\n", cpus*2)))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			res, err := k.Run(ctx)
			if closeErr := k.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			output := strings.ReplaceAll(out.String(), "\r", "")
			if err != nil || res.Kind != ExitHalt || res.Code != 0 {
				t.Fatalf("Run = %+v, %v\n%s", res, err, output)
			}
			if !strings.Contains(output, fmt.Sprintf("\n0-%d\n", cpus-1)) ||
				strings.Count(output, "sum=6000\n") != cpus*2 {
				t.Fatalf("unexpected guest output:\n%s", output)
			}
			primary := k.TranslateStats()
			t.Logf("CPU 0: %+v", primary)
			tracedCPUs := 0
			if primary.Native > 0 {
				tracedCPUs++
			}
			for i, cpu := range k.secondaries {
				if cpu == nil || cpu.cpu == nil {
					t.Errorf("CPU %d has no translator", i+1)
					continue
				}
				stats := cpu.cpu.tr.Stats()
				t.Logf("CPU %d: %+v", i+1, stats)
				if stats.Native > 0 {
					tracedCPUs++
				}
			}
			if tracedCPUs < 2 {
				t.Fatal("native execution was not observed on multiple CPUs")
			}
		})
	}
}
