//go:build experimental_smp

package linux_test

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	linux "github.com/goccy/go-linux"
)

func TestSMPExecReportsTwoCPUsAndRunsConcurrentCommands(t *testing.T) {
	for _, cpus := range []int{2, 4, 6} {
		t.Run(strconv.Itoa(cpus), func(t *testing.T) {
			testConcurrentSMPCommands(t, cpus)
		})
	}
}

func testConcurrentSMPCommands(t *testing.T, cpus int) {
	vm := boot(t, linux.Config{CPU: linux.CPUConfig{Count: cpus, JIT: linux.BasicBlockJIT}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := vm.Exec(ctx, "cat", "/sys/devices/system/cpu/online")
	if want := fmt.Sprintf("0-%d\n", cpus-1); err != nil || result.ExitCode != 0 || result.Stdout != want {
		t.Fatalf("online CPUs: %+v, %v", result, err)
	}
	var workers sync.WaitGroup
	for id := range cpus {
		workers.Go(func() {
			command := fmt.Sprintf("i=0; while [ \"$i\" -lt 2000 ]; do i=$((i+1)); done; echo worker-%d", id)
			result, err := vm.Exec(ctx, "sh", "-c", command)
			if want := fmt.Sprintf("worker-%d\n", id); err != nil || result.ExitCode != 0 || result.Stdout != want {
				t.Errorf("worker %d: %+v, %v", id, result, err)
			}
		})
	}
	workers.Wait()
}
