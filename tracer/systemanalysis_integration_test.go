//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"errors"
	"flag"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

var systemAnalysisStress = flag.Int("system-analysis-stress", 0,
	"number of fresh-attach requests TestSystemAnalysisStress issues")

// TestSystemAnalysisStress repeats the request that sporadically went
// unhandled on multi-vCPU arm64 TCG guests: a read_task_struct right after
// attaching the probe, while other threads spin. It is skipped unless
// -system-analysis-stress is set, see support/README.md.
func TestSystemAnalysisStress(t *testing.T) {
	n := *systemAnalysisStress
	if n <= 0 {
		t.Skip("enable with -system-analysis-stress=N")
	}

	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)
	probes, maps, err := prepareAnalysis(coll)
	require.NoError(t, err)
	t.Cleanup(func() {
		probes.Close()
		closeEBPFResources(maps, nil)
	})

	// Each Gosched on a locked thread hands the P off, causing a stream of
	// futex syscalls and context switches.
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			runtime.LockOSThread()
			for !stop.Load() {
				runtime.Gosched()
			}
		})
	}
	t.Cleanup(func() {
		stop.Store(true)
		wg.Wait()
	})

	var reattached, unhandled int
	var maxWait time.Duration
	start := time.Now()
	for i := range n {
		reattachesBefore := probes.reattaches
		requestStart := time.Now()
		_, _, err := probes.readTaskStruct(0, 8)
		switch {
		case errors.Is(err, errSystemAnalysisNotHandled):
			unhandled++
			t.Logf("request %d: %v", i, err)
		case err != nil:
			t.Fatalf("request %d: %v", i, err)
		case probes.reattaches != reattachesBefore:
			reattached++
			wait := time.Since(requestStart)
			maxWait = max(maxWait, wait)
			t.Logf("request %d serviced in %v, reattaches=%d",
				i, wait, probes.reattaches-reattachesBefore)
		}
		// Detach so the next request runs right after a fresh attach.
		probes.Close()
	}

	t.Logf("%d requests in %v: %d needed reattaching (max wait %v), %d unhandled",
		n, time.Since(start), reattached, maxWait, unhandled)
	require.Zero(t, unhandled, "requests never serviced")
}
