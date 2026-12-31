// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// TestProbeProgramsHaveTailCall checks every kprobe and uprobe entry point
// and each unwinder that can be a tail-call target.
// Kernels 6.13 to 7.4 give kprobe-typed programs without a tail call a private
// per-CPU stack. If a uprobe is preempted, another invocation of the same
// program on that CPU can overwrite its stack. Linux commit 0eaeda0d2075
// ("bpf: Disable private stacks for untagged kprobe programs") fixes this bug.
// https://github.com/torvalds/linux/commit/0eaeda0d2075fc7c55c55dc9b5311566aa6f193e
func TestProbeProgramsHaveTailCall(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	checked := 0
	for name, prog := range coll.Programs {
		if !strings.HasPrefix(prog.SectionName, "multi/") &&
			!strings.HasPrefix(prog.SectionName, "kprobe/") &&
			!strings.HasPrefix(prog.SectionName, "uprobe/") {
			continue
		}
		checked++
		hasTailCall := false
		for _, ins := range prog.Instructions {
			if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnTailCall {
				hasTailCall = true
				break
			}
		}
		assert.Truef(t, hasTailCall, "%s has no tail call", name)
	}
	require.NotZero(t, checked)
}
