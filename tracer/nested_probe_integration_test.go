//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer_test

import (
	"context"
	"slices"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/linux"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// globalProbe attaches kprobe__generic to spec for all processes.
type globalProbe struct {
	spec *tracer.ProbeSpec
	prog *cebpf.Program
	link link.Link
}

func (p *globalProbe) Load(_ context.Context, reg tracer.ProbeRegistrar,
	probeCtx *tracer.ProbeContext,
) error {
	originID, err := reg.Register(&pm.OriginEntry{Meta: &samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{{Type: "events", Unit: "count"}},
		AppendValues: samples.AppendFirstContextValue,
	}})
	if err != nil {
		return err
	}
	const progName = "kprobe__generic"
	coll, err := probeCtx.CollectionSpecWith(nil, []string{progName}, []string{"origin_id_probe"})
	if err != nil {
		return err
	}
	if err = coll.Variables["origin_id_probe"].Set(originID); err != nil {
		return err
	}
	if err = probeCtx.RewriteMaps(coll, nil); err != nil {
		return err
	}
	progs := make(map[string]*cebpf.Program)
	if err = probeCtx.LoadProbeUnwinders(coll, progs, []tracer.ProgLoaderHelper{
		{Name: progName, NoTailCallTarget: true, Enable: true},
	}, 0); err != nil {
		return err
	}
	p.prog = progs[progName]
	p.link, err = tracer.AttachProbe(p.prog, p.spec)
	return err
}

func (p *globalProbe) Unload() error {
	if p.link != nil {
		_ = p.link.Close()
	}
	if p.prog != nil {
		_ = p.prog.Close()
	}
	return nil
}

//go:noinline
func nestedProbeTarget() {}

func nestedEventDrops(t *testing.T, tr *tracer.Tracer) uint64 {
	t.Helper()
	id := slices.Index(support.MetricsTranslation, metrics.MetricID(metrics.IDNestedEventDrop))
	require.NotEqual(t, -1, id)
	var perCPU []uint64
	require.NoError(t, tr.GetEbpfMaps()["metrics"].Lookup(uint32(id), &perCPU))
	var sum uint64
	for _, n := range perCPU {
		sum += n
	}
	return sum
}

// TestKprobeNestedInUprobe verifies that a kprobe hitting while a uprobe is being
// unwound on the same CPU drops neither event. To not depend on preemption, the
// kprobe is on the kernel function with which the unwinder reads the user stack.
func TestKprobeNestedInUprobe(t *testing.T) {
	major, _, _, err := linux.GetCurrentKernelVersion()
	require.NoError(t, err)
	if major < 6 {
		t.Skip("before Linux 6.0 no kprobe program runs on top of a uprobe one")
	}

	tr, err := tracer.NewTracer(t.Context(), &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     interpreterconfig.Config{},
		SamplesPerSecond:       20,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
	})
	require.NoError(t, err)
	defer tr.Close()
	tr.StartPIDEventProcessor(t.Context())
	require.NoError(t, tr.StartMapMonitors(t.Context()))

	stats, err := cebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	require.NoError(t, err)
	defer stats.Close()

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	kprobe := &globalProbe{spec: &tracer.ProbeSpec{
		Mode: tracer.ProbeModeKprobe, Symbol: "copy_from_user_nofault",
	}}
	defer kprobe.Unload()
	require.NoError(t, tr.Enable(t.Context(), kprobe))
	uprobe := &globalProbe{spec: &tracer.ProbeSpec{
		Mode:   tracer.ProbeModeUprobe,
		Target: "/proc/self/exe",
		Symbol: "go.opentelemetry.io/ebpf-profiler/tracer_test.nestedProbeTarget",
	}}
	defer uprobe.Unload()
	require.NoError(t, tr.Enable(t.Context(), uprobe))

	// The kprobe only runs once this process is known and its user stack is unwound.
	const wantNested = 100
	require.Eventually(t, func() bool {
		for range 10 {
			nestedProbeTarget()
		}
		s, err := kprobe.prog.Stats()
		return err == nil && s.RunCount >= wantNested
	}, 20*time.Second, 10*time.Millisecond, "kprobe did not run nested in the uprobe")
	require.Zero(t, nestedEventDrops(t, tr), "nested events were dropped")
}
