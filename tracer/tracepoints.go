// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
)

// attachToTracepoint attaches an eBPF program of type tracepoint to a tracepoint in the kernel
// defined by group and name.
// Otherwise it returns an error.
func (t *Tracer) attachToTracepoint(group, name string, prog *ebpf.Program) error {
	hp := hookPoint{
		group: group,
		name:  name,
	}
	hook, err := link.Tracepoint(hp.group, hp.name, prog, nil)
	if err != nil {
		return fmt.Errorf("failed to configure tracepoint on %#v: %v", hp, err)
	}
	h := t.hooks.WLock()
	h.m[hp] = hook
	t.hooks.WUnlock(&h)
	return nil
}

// AttachSchedMonitor attaches tracepoints to the process scheduler. sched_process_free
// detects process exit so associated data can be cleaned up; sched_process_exec detects
// exec so the process image is replaced (best-effort, falling back to path comparison).
func (t *Tracer) AttachSchedMonitor() error {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		return fmt.Errorf("failed to adjust rlimit: %v", err)
	}

	defer restoreRlimit()
	name := schedProcessFreeHookName(libpf.MapKeysToSet(t.ebpfProgs))
	if err := t.attachToTracepoint("sched", "sched_process_free", t.ebpfProgs[name]); err != nil {
		return err
	}

	if t.sysConfigVars.pid_ns_translation_mode == ebpfPIDNSTranslationModeNone {
		if prog, ok := t.ebpfProgs["tracepoint__sched_process_exec"]; ok {
			if err := t.attachToTracepoint("sched", "sched_process_exec", prog); err != nil {
				log.Warnf("Failed to attach sched_process_exec monitor, using path fallback: %v", err)
			} else if t.processManager != nil {
				t.processManager.SetExecEventsEnabled(true)
			}
		} else {
			log.Warn("eBPF program tracepoint__sched_process_exec not found, using path fallback")
		}
	}
	return nil
}

// AttachPrctlMonitor attaches a tracepoint on prctl() to detect when a process
// names an anonymous VMA "OTEL_CTX" via prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...).
// This triggers a PID resynchronization so the profiler can discover newly published
// process context mappings.
func (t *Tracer) AttachPrctlMonitor() error {
	prog, ok := t.ebpfProgs["tracepoint__sys_exit_prctl"]
	if !ok {
		return fmt.Errorf("eBPF program tracepoint__sys_exit_prctl not found")
	}
	return t.attachToTracepoint("syscalls", "sys_exit_prctl", prog)
}
