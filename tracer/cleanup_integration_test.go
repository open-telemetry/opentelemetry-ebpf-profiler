//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"os"
	"strconv"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/elastic/go-perf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/kallsyms"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
)

// countBPFObjects returns how many eBPF objects this process currently holds open.
// Maps and programs are anonymous inodes, so the link target of the file descriptor
// identifies them.
func countBPFObjects(t *testing.T) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)

	n := 0
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		// The descriptor may be gone by the time it is read, which is not an error.
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if err != nil {
			continue
		}
		if target == "anon_inode:bpf-map" || target == "anon_inode:bpf-prog" ||
			target == "anon_inode:btf" {
			n++
		}
	}
	return n
}

func TestAttachTracerClosesPerfEventsOnSetBPFFailure(t *testing.T) {
	newProgram := func(programType cebpf.ProgramType) *cebpf.Program {
		prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
			Type: programType,
			Instructions: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0),
				asm.Return(),
			},
			License: "GPL",
		})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, prog.Close()) })
		return prog
	}
	countPerfEvents := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		n := 0
		for _, entry := range entries {
			if target, err := os.Readlink("/proc/self/fd/" + entry.Name()); err == nil &&
				target == "anon_inode:[perf_event]" {
				n++
			}
		}
		return n
	}

	cpus, err := onlineCPUsOnce()
	require.NoError(t, err)
	require.NotEmpty(t, cpus)
	cpus = cpus[:1]

	trc := &Tracer{
		ebpfProgs:        map[string]*cebpf.Program{"native_tracer_entry": newProgram(cebpf.PerfEvent)},
		perfEntrypoints:  xsync.NewRWMutex([]*perf.Event(nil)),
		samplesPerSecond: 20,
	}
	t.Cleanup(func() {
		events := trc.perfEntrypoints.WLock()
		defer trc.perfEntrypoints.WUnlock(&events)
		terminatePerfEvents(*events)
	})

	before := countPerfEvents()
	require.NoError(t, trc.AttachTracer(cpus))
	require.Equal(t, before+1, countPerfEvents())

	// Opening another event still works, but the kernel rejects attaching a
	// socket filter to a software perf event.
	trc.ebpfProgs["native_tracer_entry"] = newProgram(cebpf.SocketFilter)
	require.ErrorContains(t, trc.AttachTracer(cpus), "failed to attach eBPF program to perf event")
	require.Equal(t, before, countPerfEvents(), "failed attachment leaked a perf event")
	events := trc.perfEntrypoints.RLock()
	defer trc.perfEntrypoints.RUnlock(&events)
	require.Empty(t, *events, "rollback left closed events registered")
}

// TestInitializeMapsAndProgramsCleansUpOnFailure checks that a failed setup does not
// leave eBPF objects loaded in the kernel. The collector may keep running after the
// error depending on its error mode, so whatever was loaded before the failure has to
// be released rather than left for the garbage collector to reclaim.
func TestInitializeMapsAndProgramsCleansUpOnFailure(t *testing.T) {
	symbolizer, err := kallsyms.NewSymbolizer()
	require.NoError(t, err)
	defer symbolizer.Close()

	kmod, err := symbolizer.Snapshot().GetModuleByName(kallsyms.Kernel)
	require.NoError(t, err)

	// The highest verifier log flag is BPF_LOG_FIXED (8), so the kernel rejects a
	// log level of 16 with EINVAL for every program. Programs are loaded after all
	// maps, so every map has been created by then and must not be left behind.
	cfg := &Config{
		InterpretersConfig:  interpreterconfig.AllInterpreters(),
		SamplesPerSecond:    20,
		BPFVerifierLogLevel: 1 << 4,
	}

	// Other tests in this package hold eBPF objects of their own, and the garbage
	// collector may release them at any point, so only require that the failed
	// initialization did not add to the count.
	before := countBPFObjects(t)
	ebpfMaps, ebpfProgs, _, err := initializeMapsAndPrograms(kmod, cfg,
		&pm.OriginRegistry{}, &SysConfigVars{})
	require.ErrorContains(t, err, "failed to load unwinder eBPF programs")
	require.Nil(t, ebpfMaps)
	require.Nil(t, ebpfProgs)

	require.LessOrEqual(t, countBPFObjects(t), before,
		"failed initialization left eBPF objects loaded")
}
