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

// TestUnwindersHaveTailCall verifies that every unwinder contains a tail call.
// Kernel bug: kernels 6.13 to 7.4 run kprobe-typed programs without a tail call on a
// per-CPU private stack, which is not safe for uprobes as they can be preempted:
// another run of the program on the same CPU overwrites the stack of the preempted
// one. Fixed by Linux commit 0eaeda0d2075 ("bpf: Disable private stacks for untagged
// kprobe programs"):
// https://github.com/torvalds/linux/commit/0eaeda0d2075fc7c55c55dc9b5311566aa6f193e
func TestUnwindersHaveTailCall(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	unwinders := 0
	for name, prog := range coll.Programs {
		if !strings.HasPrefix(prog.SectionName, "multi/") &&
                        !strings.HasPrefix(prog.SectionName, "kprobe/") &&
                        !strings.HasPrefix(prog.SectionName, "uprobe/") {
			continue
		}
		unwinders++
		hasTailCall := false
		for _, ins := range prog.Instructions {
			if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnTailCall {
				hasTailCall = true
				break
			}
		}
		assert.Truef(t, hasTailCall, "%s has no tail call", name)
	}
	require.NotZero(t, unwinders)
}
