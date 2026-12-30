// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
)

// Verify synchronized once-per-loaded-FileID deduplication under concurrency,
// interned libpf.String fileName handling, and graceful handling of unknown FileIDs.
func TestReportUncoveredFileConcurrentDedupAndUnknown(t *testing.T) {
	fileA := host.FileID(0xaaaaaaaaaaaaaaaa)
	fileB := host.FileID(0xbbbbbbbbbbbbbbbb)
	fileUnknown := host.FileID(0xcccccccccccccccc)

	mgr := &ExecutableInfoManager{
		state: xsync.NewRWMutex(executableInfoManagerState{
			executables: map[host.FileID]*entry{
				fileA: {fileName: libpf.Intern("/usr/lib/libexample_a.so"), rc: 2},
				fileB: {fileName: libpf.Intern("/usr/lib/libexample_b.so"), rc: 1},
			},
			unusedExecutables: map[host.FileID]time.Time{},
		}),
	}

	// Unknown / unloaded FileID must not panic and must return false.
	require.False(t, mgr.ReportUncoveredFile(fileUnknown))

	// 32 goroutines concurrently reporting the same FileID: exactly one must win.
	const goroutines = 32
	var reportedCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range goroutines {
		wg.Go(func() {
			<-start
			if mgr.ReportUncoveredFile(fileA) {
				reportedCount.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	require.Equal(t, int32(1), reportedCount.Load(),
		"concurrent ReportUncoveredFile calls for the same FileID must report exactly once")

	// Subsequent call on fileA remains deduplicated.
	require.False(t, mgr.ReportUncoveredFile(fileA))

	// Distinct FileID is reported independently, once.
	require.True(t, mgr.ReportUncoveredFile(fileB))
	require.False(t, mgr.ReportUncoveredFile(fileB))
}
