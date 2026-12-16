// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/pdata/pprofile"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

func TestCollectorReporterReportTraceEvent(t *testing.T) {
	for _, tt := range []struct {
		name   string
		trace  *libpf.Trace
		meta   *samples.TraceEventMeta
		nextFn xconsumer.ConsumeProfilesFunc
	}{
		{
			name:  "with no next consumer",
			trace: &libpf.Trace{},
			meta:  &samples.TraceEventMeta{},
		},
		{
			name:  "with a next consumer that succeeds",
			trace: &libpf.Trace{},
			meta:  &samples.TraceEventMeta{},
			nextFn: func(_ context.Context, _ pprofile.Profiles) error {
				return nil
			},
		},
		{
			name:  "with a next consumer that returns an error",
			trace: &libpf.Trace{},
			meta:  &samples.TraceEventMeta{},
			nextFn: func(_ context.Context, _ pprofile.Profiles) error {
				return errors.New("next consumer failed")
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var next xconsumer.Profiles

			if tt.nextFn != nil {
				var err error
				next, err = xconsumer.NewProfiles(tt.nextFn)
				require.NoError(t, err)
			}

			r, err := NewCollector(&Config{}, next)
			require.NoError(t, err)
			if err := r.ReportTraceEvent(tt.trace, tt.meta); err != nil &&
				!errors.Is(err, errUnknownProfileType) {
				t.Fatal(err)
			}
		})
	}
}

func TestCollectorReporterShutdown(t *testing.T) {
	var canceled atomic.Bool
	consumerStarted := make(chan struct{})
	next, err := xconsumer.NewProfiles(func(ctx context.Context, _ pprofile.Profiles) error {
		close(consumerStarted)
		<-ctx.Done()
		canceled.Store(true)
		return nil
	})
	require.NoError(t, err)

	r, err := NewCollector(&Config{
		ReportInterval: 10 * time.Millisecond,
	}, next)
	require.NoError(t, err)

	traceEventsPtr := r.traceEvents.WLock()
	tree := (*traceEventsPtr)
	tree[samples.ResourceKey{PID: 1}] = samples.ResourceToProfiles{Events: map[*samples.TypeMetadata]samples.SampleToEvents{
		profileTypeProbe: {
			{}: {
				Frames: func() libpf.Frames {
					frames := make(libpf.Frames, 0, 1)
					frames.Append(&libpf.Frame{
						Type:            libpf.KernelFrame,
						AddressOrLineno: 0xef,
						FunctionName:    libpf.Intern("func1"),
					})
					return frames
				}(),
				Timestamps: []uint64{1, 2, 3, 4},
			},
		},
	}}
	r.traceEvents.WUnlock(&traceEventsPtr)

	ctx, cancelFn := context.WithCancel(t.Context())
	require.NoError(t, r.Start(ctx))
	// BLOCK until the consumer is actually running
	<-consumerStarted
	cancelFn()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.True(collect, canceled.Load())
	}, 5*time.Second, 100*time.Millisecond, "consumer did not exit after context cancellation")
}

func TestCollectorReporterStopWaitsForConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		var exited atomic.Bool
		next, err := xconsumer.NewProfiles(func(ctx context.Context, _ pprofile.Profiles) error {
			close(started)
			<-ctx.Done()
			time.Sleep(time.Second) // Simulate cleanup using the synctest clock.
			exited.Store(true)
			return nil
		})
		require.NoError(t, err)
		r, err := NewCollector(&Config{ReportInterval: time.Second}, next)
		require.NoError(t, err)
		require.NoError(t, r.ReportTraceEvent(singleNativeFrameTrace(), &samples.TraceEventMeta{
			ProfileType: profileTypeProbe, Timestamp: 1,
		}))
		require.NoError(t, r.Start(t.Context()))
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("consumer did not start")
		}
		r.Stop()
		require.True(t, exited.Load(), "Stop returned before the consumer exited")
	})
}

func TestFlushCanceled(t *testing.T) {
	r, err := NewCollector(&Config{ReportInterval: time.Hour}, nil)
	require.NoError(t, err)
	require.NoError(t, r.Start(t.Context()))
	r.Stop()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, r.Flush(ctx), context.Canceled)
}

type countingSnapshotSource struct {
	calls int
}

func (s *countingSnapshotSource) ProduceSnapshots() []samples.SnapshotProfile {
	s.calls++
	return nil
}

func TestFlushSkipsSnapshots(t *testing.T) {
	r, err := NewCollector(&Config{ReportInterval: time.Hour}, nil)
	require.NoError(t, err)

	source := &countingSnapshotSource{}
	r.SetSnapshotSource(source)
	require.NoError(t, r.Start(t.Context()))
	require.NoError(t, r.reportProfile(t.Context(), false))
	require.Equal(t, 1, source.calls)

	r.Stop()
	require.NoError(t, r.Flush(t.Context()))
	require.Equal(t, 1, source.calls)
	require.Same(t, source, r.snapshotSource)
}
