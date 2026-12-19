// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stackdeltatypes

import (
	"debug/elf"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestEncodeRule(t *testing.T) {
	sp, fp, cfa := support.UnwindRegSp, support.UnwindRegFp, support.UnwindRegCfa
	lr := support.UnwindRegLr

	tests := map[string]struct {
		arch elf.Machine
		info UnwindInfo
		rule StackDeltaRule
		// extended is true if the unwind info cannot be expressed as StackDeltaRule
		extended bool
	}{
		"x86 sp, fp unchanged": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: sp, Param: 8},
			rule: StackDeltaRule{Param: 8},
		},
		"x86 sp, fp at cfa-16": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: sp, Param: 0xfff8, AuxBaseReg: cfa, AuxParam: -16},
			rule: StackDeltaRule{Param: 0xfff8, AuxParam: -16},
		},
		"x86 sp, large frame": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: cfa, AuxParam: -16},
			rule: StackDeltaRule{Param: 0x10000, AuxParam: -16},
		},
		"x86 sp, fp at cfa-48": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: sp, Param: 0x38, AuxBaseReg: cfa, AuxParam: -48},
			rule: StackDeltaRule{Param: 0x38, AuxParam: -48},
		},
		"x86 frame pointer": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: fp, Param: 16, AuxBaseReg: cfa, AuxParam: -16},
			rule: StackDeltaRule{Param: 16, AuxParam: -16,
				Flags: support.DeltaRuleBaseFP},
		},
		"x86 fp, fp relative to fp": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: fp, Param: 16, AuxBaseReg: fp, AuxParam: 0},
			rule: StackDeltaRule{Param: 16, AuxParam: -16,
				Flags: support.DeltaRuleBaseFP},
		},
		"x86 negative param": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: sp, Param: -8},
			rule: StackDeltaRule{Param: -8},
		},
		"x86 fp read from cfa+0 is not expressible": {
			arch:     elf.EM_X86_64,
			info:     UnwindInfo{BaseReg: sp, Param: 8, AuxBaseReg: cfa},
			extended: true,
		},
		"x86 sp, fp relative to fp": {
			arch:     elf.EM_X86_64,
			info:     UnwindInfo{BaseReg: sp, Param: 8, AuxBaseReg: fp},
			extended: true,
		},
		"x86 deref": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{Flags: support.UnwindFlagDerefCfa, BaseReg: sp, Param: 0x18,
				AuxBaseReg: cfa, AuxParam: -24},
			extended: true,
		},
		"x86 leaf only register": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{Flags: support.UnwindFlagLeafOnly,
				BaseReg: support.UnwindRegX86RAX, Param: 8},
			extended: true,
		},
		"x86 ra in register": {
			arch:     elf.EM_X86_64,
			info:     UnwindInfo{BaseReg: sp | support.UnwindRegX86RDI<<4, Param: 8},
			extended: true,
		},
		"x86 fp offset out of range": {
			arch:     elf.EM_X86_64,
			info:     UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: cfa, AuxParam: -0x10000},
			extended: true,
		},
		"arm64 entry": {
			arch: elf.EM_AARCH64,
			info: UnwindInfoLR,
			rule: StackDeltaRule{Flags: support.DeltaRuleRALR},
		},
		"arm64 sp, ra in lr": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0xfff0, AuxBaseReg: lr},
			rule: StackDeltaRule{Param: 0xfff0, Flags: support.DeltaRuleRALR},
		},
		"arm64 frame record at sp": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -0x28},
			rule: StackDeltaRule{Param: 0x30, AuxParam: -0x28,
				Flags: support.DeltaRuleFrame},
		},
		"arm64 frame record at cfa-16": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -8},
			rule: StackDeltaRule{Param: 0x30, AuxParam: -8,
				Flags: support.DeltaRuleFrame},
		},
		"arm64 frame record in the middle": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -0x18},
			rule: StackDeltaRule{Param: 0x30, AuxParam: -0x18,
				Flags: support.DeltaRuleFrame},
		},
		"arm64 fp based frame": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: fp, Param: 0x20,
				AuxBaseReg: cfa, AuxParam: -0x18},
			rule: StackDeltaRule{Param: 0x20, AuxParam: -0x18,
				Flags: support.DeltaRuleBaseFP | support.DeltaRuleFrame},
		},
		"arm64 go: ra at sp": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0x40, AuxBaseReg: sp},
			rule: StackDeltaRule{Param: 0x40, AuxParam: -0x40},
		},
		"arm64 synthetic: ra at fp+8": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: fp, Param: 0x50, AuxBaseReg: fp, AuxParam: 8},
			rule: StackDeltaRule{Param: 0x50, AuxParam: -0x48,
				Flags: support.DeltaRuleBaseFP},
		},
		"arm64 param not aligned": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0x28, AuxBaseReg: lr},
			rule: StackDeltaRule{Param: 0x28, Flags: support.DeltaRuleRALR},
		},
		"arm64 large frame": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: lr},
			rule: StackDeltaRule{Param: 0x10000, Flags: support.DeltaRuleRALR},
		},
		"arm64 ra offset out of range": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0x20000, AuxBaseReg: cfa,
				AuxParam: -0x10000},
			extended: true,
		},
		"arm64 no ra rule": {
			arch:     elf.EM_AARCH64,
			info:     UnwindInfo{BaseReg: sp, Param: 0x10},
			extended: true,
		},
		"arm64 leaf only": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagLeafOnly, BaseReg: sp, Param: 0x10,
				AuxBaseReg: lr},
			extended: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			encoder := NewEncoder(test.arch)
			rule, ok := encoder.Rule(test.info)
			require.Equal(t, !test.extended, ok)
			if !ok {
				return
			}
			assert.Equal(t, test.rule, rule)
		})
	}
}

func TestEncodeMerge(t *testing.T) {
	sp, cfa, lr := support.UnwindRegSp, support.UnwindRegCfa, support.UnwindRegLr
	x86sp := func(param, fpOffs int32) UnwindInfo {
		info := UnwindInfo{BaseReg: sp, Param: param}
		if fpOffs != 0 {
			info.AuxBaseReg = cfa
			info.AuxParam = fpOffs
		}
		return info
	}
	arm64frame := UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
		AuxBaseReg: cfa, AuxParam: -0x28}

	tests := map[string]struct {
		arch        elf.Machine
		delta, next StackDelta
		merged      StackDeltaRule
		ok          bool
	}{
		"x86 one byte push": {
			arch:   elf.EM_X86_64,
			delta:  StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:   StackDelta{Offset: 0x11, Info: x86sp(16, 0)},
			merged: StackDeltaRule{Param: 8, Merge: 1},
			ok:     true,
		},
		"x86 two byte pop": {
			arch:   elf.EM_X86_64,
			delta:  StackDelta{Offset: 0x10, Info: x86sp(0x28, -16)},
			next:   StackDelta{Offset: 0x12, Info: x86sp(0x20, -16)},
			merged: StackDeltaRule{Param: 0x28, AuxParam: -16, Merge: 2 | support.DeltaMergeNegative},
			ok:     true,
		},
		"x86 too far": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x13, Info: x86sp(16, 0)},
		},
		"x86 fp rule changes": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x11, Info: x86sp(16, -16)},
		},
		"x86 large stack adjustment": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x12, Info: x86sp(0x28, 0)},
		},
		"x86 command": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoStop},
			next:  StackDelta{Offset: 0x11, Info: x86sp(16, 0)},
		},
		"arm64 entry and frame setup": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x14, Info: arm64frame},
			merged: StackDeltaRule{Param: 0x30, AuxParam: -0x28,
				Flags: support.DeltaRuleFrame, Merge: 1},
			ok: true,
		},
		"arm64 entry of two instructions": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next: StackDelta{Offset: 0x18,
				Info: UnwindInfo{BaseReg: sp, Param: 0x40, AuxBaseReg: lr}},
			merged: StackDeltaRule{Param: 0x40, Flags: support.DeltaRuleRALR,
				Merge: 2},
			ok: true,
		},
		"arm64 entry too long": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x1c, Info: arm64frame},
		},
		"arm64 not entry": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: arm64frame},
			next:  StackDelta{Offset: 0x14, Info: UnwindInfoLR},
		},
		"arm64 command": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x14, Info: UnwindInfoFramePointer},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			bb := &BasicBlock{End: 0x100, Deltas: StackDeltaArray{test.delta, test.next}}
			var deltas []MergedDelta
			require.NoError(t, NewEncoder(test.arch).ForEachDelta(bb,
				func(delta *MergedDelta) error {
					deltas = append(deltas, *delta)
					return nil
				}))
			if !test.ok {
				require.Len(t, deltas, 2)
				assert.Zero(t, deltas[0].Rule.Merge)
				return
			}
			require.Len(t, deltas, 1)
			assert.Equal(t, test.merged, deltas[0].Rule)
			assert.Equal(t, uint64(test.next.Offset), deltas[0].EndAddr)
			assert.Equal(t, test.next.Info, deltas[0].EndInfo)
		})
	}
}
