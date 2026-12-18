// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pprofile"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

func TestReportTraceEventUnreportedValues(t *testing.T) {
	for _, width := range []int{1, 2} {
		t.Run(fmt.Sprintf("width_%d", width), func(t *testing.T) {
			reporter := createTestBaseReporter(t, nil)
			calls := 0
			profileType := &samples.TypeMetadata{
				SampleTypes: make([]samples.SampleType, width),
				AppendValues: func(dst []int64, meta *samples.TraceEventMeta) []int64 {
					calls++
					for range width {
						dst = append(dst, int64(meta.ContextValues[0]))
					}
					return dst
				},
			}
			for i := range profileType.SampleTypes {
				profileType.SampleTypes[i] = samples.SampleType{
					Type: fmt.Sprintf("samples_%d", i), Unit: "count",
				}
			}
			trace := singleNativeFrameTrace()
			contextValues := []uint64{42}
			meta := &samples.TraceEventMeta{
				ProfileType: profileType, ContextValues: contextValues,
				PID: 1, TID: 2, Timestamp: 1_000_000_001,
			}
			require.NoError(t, reporter.ReportTraceEvent(trace, meta))
			// Reuse the input buffer, just as the trace event pool does.
			contextValues[0] = 99
			meta.Timestamp++
			require.NoError(t, reporter.ReportTraceEvent(trace, meta))
			require.Equal(t, 2, calls, "discarded transforms must still run")

			treePtr := reporter.traceEvents.WLock()
			defer reporter.traceEvents.WUnlock(&treePtr)
			events := (*treePtr)[meta.ResourceKey()].Events[profileType]
			require.Len(t, events, 1)
			for _, event := range events {
				require.Nil(t, event.Values)
				require.Equal(t, []uint64{1_000_000_001, 1_000_000_002}, event.Timestamps)
			}

			// Legacy buffers retained values even though they were never emitted.
			// With one resource and one sample the dictionary order is deterministic,
			// so assert byte-for-byte identical exports before and after restoring them.
			start, end := time.Unix(1, 0), time.Unix(2, 0)
			got, err := reporter.pdata.Generate(*treePtr, "test", "1", start, end)
			require.NoError(t, err)
			require.Equal(t, width, got.SampleCount())
			for _, event := range events {
				for _, value := range []int64{42, 99} {
					for range width {
						event.Values = append(event.Values, value)
					}
				}
			}
			want, err := reporter.pdata.Generate(*treePtr, "test", "1", start, end)
			require.NoError(t, err)
			marshaler := &pprofile.ProtoMarshaler{}
			gotBytes, err := marshaler.MarshalProfiles(got)
			require.NoError(t, err)
			wantBytes, err := marshaler.MarshalProfiles(want)
			require.NoError(t, err)
			assert.Equal(t, wantBytes, gotBytes)
		})
	}
}

func TestReportTraceEventValueValidation(t *testing.T) {
	for _, reportValues := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			for _, badWidth := range []int{0, 1, 3} {
				name := fmt.Sprintf("report_%t/existing_%t/width_%d", reportValues, existing, badWidth)
				t.Run(name, func(t *testing.T) {
					reporter := createTestBaseReporter(t, nil)
					width := 2
					profileType := &samples.TypeMetadata{
						SampleTypes: []samples.SampleType{
							{Type: "space", Unit: "bytes"},
							{Type: "objects", Unit: "count"},
						},
						ReportValues: reportValues,
						AppendValues: func(dst []int64, _ *samples.TraceEventMeta) []int64 {
							for range width {
								dst = append(dst, 7)
							}
							return dst
						},
					}
					trace := singleNativeFrameTrace()
					meta := &samples.TraceEventMeta{ProfileType: profileType, Timestamp: 1}
					if existing {
						require.NoError(t, reporter.ReportTraceEvent(trace, meta))
					}
					width = badWidth
					meta.Timestamp = 2
					err := reporter.ReportTraceEvent(trace, meta)
					require.ErrorContains(t, err, fmt.Sprintf("appended %d values, expected 2", badWidth))

					treePtr := reporter.traceEvents.RLock()
					defer reporter.traceEvents.RUnlock(&treePtr)
					events := (*treePtr)[meta.ResourceKey()].Events[profileType]
					if !existing {
						require.Empty(t, events)
						return
					}
					require.Len(t, events, 1)
					for _, event := range events {
						assert.Equal(t, []uint64{1}, event.Timestamps, "rejected event must not be recorded")
						if reportValues {
							assert.Equal(t, []int64{7, 7}, event.Values)
						} else {
							assert.Nil(t, event.Values)
						}
					}
				})
			}
		}
	}
}

func TestReportTraceEventUnreportedValuesConcurrent(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	trace := singleNativeFrameTrace()
	// Trace.Hash caches its result; warm it before sharing the trace.
	_ = trace.Hash()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			meta := &samples.TraceEventMeta{
				ProfileType: profileTypeSampling, PID: 1, TID: libpf.PID(i + 1),
				ContextValues: []uint64{uint64(i)},
			}
			for j := range 32 {
				meta.Timestamp = libpf.UnixTime64(j + 1)
				assert.NoError(t, reporter.ReportTraceEvent(trace, meta))
			}
		})
	}
	wg.Wait()

	treePtr := reporter.traceEvents.RLock()
	defer reporter.traceEvents.RUnlock(&treePtr)
	events := (*treePtr)[samples.ResourceKey{PID: 1}].Events[profileTypeSampling]
	require.Len(t, events, 16)
	for _, event := range events {
		assert.Nil(t, event.Values)
		assert.Len(t, event.Timestamps, 32)
	}
}

func TestReportTraceEventUnreportedValuesDoNotAffectSnapshots(t *testing.T) {
	reporter := createTestBaseReporter(t, nil)
	trace := singleNativeFrameTrace()
	meta := &samples.TraceEventMeta{ProfileType: profileTypeSampling, PID: 1, Timestamp: 1}
	require.NoError(t, reporter.ReportTraceEvent(trace, meta))
	row := samples.SnapshotSample{
		ResourceKey: meta.ResourceKey(), TraceHash: trace.Hash(), Frames: trace.Frames,
	}
	reporter.SetSnapshotSource(&testSnapshotSource{profiles: []samples.SnapshotProfile{{
		ProfileType: profileTypeSampling,
		Samples:     []samples.SnapshotSample{row, row},
	}}})
	treePtr := reporter.traceEvents.WLock()
	defer reporter.traceEvents.WUnlock(&treePtr)
	reporter.mergeSnapshots(*treePtr)
	rtp := (*treePtr)[meta.ResourceKey()]
	for _, event := range rtp.Events[profileTypeSampling] {
		assert.Nil(t, event.Values)
		assert.Equal(t, []uint64{1}, event.Timestamps)
	}
	require.Len(t, rtp.Snapshots[profileTypeSampling], 1)
	for _, snapshot := range rtp.Snapshots[profileTypeSampling] {
		assert.Equal(t, []int64{2}, snapshot.Values)
		assert.Empty(t, snapshot.Timestamps)
	}
}
