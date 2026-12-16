//go:build experimental_smp

package kernel_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-linux/internal/jit"
	"github.com/goccy/go-linux/internal/kernel"
)

func TestSMPBootRunsTwoCPUs(t *testing.T) {
	out := &console{}
	k, err := kernel.New(kernel.Config{CPUs: 2, MemoryBytes: 192 << 20, Console: out})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()

	k.Input([]byte("cat /sys/devices/system/cpu/online; nproc; echo ready=$((6*7)); poweroff -f\n"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := k.Run(ctx)
	if err != nil || result.Kind != kernel.ExitHalt || result.Code != 0 {
		t.Fatalf("boot: %+v, %v\n%s", result, err, out.String())
	}
	output := strings.ReplaceAll(out.String(), "\r", "")
	for _, want := range []string{"\n0-1\n", "\n2\n", "\nready=42\n"} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q\n%s", want, output)
		}
	}
}

func TestSMPRegionJITCompilesGuestCode(t *testing.T) {
	if err := jit.Available(); err != nil {
		t.Skip(err)
	}
	out := &console{}
	const marker = "smp-jit-done"
	k, err := kernel.New(kernel.Config{CPUs: 2, MemoryBytes: 192 << 20, Console: out, JIT: true})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	k.Input([]byte("i=0; while [ \"$i\" -lt 12000 ]; do i=$((i+1)); done; echo " + marker + "; poweroff -f\n"))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := k.Run(ctx)
	if err != nil || result.Kind != kernel.ExitHalt || result.Code != 0 {
		t.Fatalf("boot: %+v, %v\n%s", result, err, out.String())
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ReplaceAll(out.String(), "\r", ""), "\n"+marker+"\n") {
		t.Fatalf("missing result\n%s", out.String())
	}
	if stats := k.JITStats(); !stats.Enabled || stats.Compiled == 0 {
		t.Fatalf("JIT did not compile guest code: %+v", stats)
	} else {
		t.Logf("compiled %d regions, refused %d", stats.Compiled, stats.Refused)
	}
}
