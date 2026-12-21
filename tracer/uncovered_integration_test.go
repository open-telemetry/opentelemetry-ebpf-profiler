//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer_test

import (
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

func newUncoveredTestTracer(t *testing.T, verifierLogLevel uint32) *tracer.Tracer {
	t.Helper()
	ctx := t.Context()
	tr, err := tracer.NewTracer(ctx, &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     interpreterconfig.AllInterpreters(),
		FilterErrorFrames:      false,
		SamplesPerSecond:       20,
		MapScaleFactor:         0,
		KernelVersionCheck:     true,
		BPFVerifierLogLevel:    verifierLogLevel,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
		VerboseMode:            true,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		tr.Close()
	})
	return tr
}

// T4: Verify V2 adds zero extra BPF maps (no LRU or event hash map), keeps inhibit_events
// at max_entries=2, and passes the real Linux kernel eBPF verifier.
func TestUncoveredEBPFVerifierAndNoExtraMaps(t *testing.T) {
	tr := newUncoveredTestTracer(t, 0)
	maps := tr.GetEbpfMaps()

	_, hasLRU := maps["reported_uncovered_files"]
	require.False(t, hasLRU, "V2 must not add reported_uncovered_files LRU map")

	_, hasEvents := maps["uncovered_file_events"]
	require.False(t, hasEvents, "V2 must not add uncovered_file_events map")

	inhibitMap, ok := maps["inhibit_events"]
	require.True(t, ok, "inhibit_events map must exist")
	inhibitInfo, err := inhibitMap.Info()
	require.NoError(t, err)
	require.Equal(t, uint32(2), inhibitInfo.MaxEntries)
}

// T5: Verify all eBPF programs load and pass the real Linux kernel verifier via
// tracer.NewTracer with LogLevelStats enabled, after kernel-version compatibility
// adaptations (such as disableVMAHelperCalls on Linux 5.10).
func TestUncoveredEBPFVerifierLoadWithStats(t *testing.T) {
	tr := newUncoveredTestTracer(t, uint32(cebpf.LogLevelStats))
	require.NotNil(t, tr)
}
