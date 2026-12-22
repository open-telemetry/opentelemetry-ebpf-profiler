// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stackdeltatypes // import "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"

import (
	"debug/elf"
	"math"
	"runtime"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// StackDeltaRule and StackDeltaExtRule are aliased to the eBPF header versions.
type (
	StackDeltaRule    = support.StackDeltaRule
	StackDeltaExtRule = support.StackDeltaExtRule
)

// Encoder converts UnwindInfo to StackDeltaRule for a machine architecture.
type Encoder struct {
	arch elf.Machine
}

// NewEncoder returns the Encoder for the given machine architecture.
func NewEncoder(arch elf.Machine) Encoder {
	return Encoder{arch: arch}
}

// NativeEncoder returns the Encoder for the architecture of this process.
func NativeEncoder() Encoder {
	switch runtime.GOARCH {
	case "amd64":
		return NewEncoder(elf.EM_X86_64)
	case "arm64":
		return NewEncoder(elf.EM_AARCH64)
	default:
		return NewEncoder(elf.EM_NONE)
	}
}

// Rule converts the UnwindInfo to StackDeltaRule if it can express the unwind rule.
func (e Encoder) Rule(info UnwindInfo) (StackDeltaRule, bool) {
	rule := StackDeltaRule{Param: info.Param}
	switch info.BaseReg {
	case support.UnwindRegSp:
	case support.UnwindRegFp:
		rule.Flags |= support.DeltaRuleBaseFP
	default:
		return StackDeltaRule{}, false
	}

	// The auxiliary register is relative to CFA in StackDeltaRule.
	var auxParam int64
	hasAux := true
	switch info.AuxBaseReg {
	case support.UnwindRegCfa:
		auxParam = int64(info.AuxParam)
	case info.BaseReg:
		auxParam = int64(info.AuxParam) - int64(info.Param)
	default:
		hasAux = false
	}
	if auxParam < math.MinInt16 || auxParam > math.MaxInt16 {
		return StackDeltaRule{}, false
	}
	rule.AuxParam = int16(auxParam)

	switch e.arch {
	case elf.EM_X86_64:
		switch {
		case info.Flags != 0:
		case hasAux:
			// Zero means that FP is unchanged.
			return rule, rule.AuxParam != 0
		case info.AuxBaseReg == support.UnwindRegInvalid && info.AuxParam == 0:
			return rule, true
		}
	case elf.EM_AARCH64:
		switch {
		case info.Flags == 0 && info.AuxBaseReg == support.UnwindRegLr && info.AuxParam == 0:
			rule.Flags |= support.DeltaRuleRALR
			return rule, true
		case info.Flags == 0 && hasAux:
			return rule, true
		case info.Flags == support.UnwindFlagFrame && hasAux:
			rule.Flags |= support.DeltaRuleFrame
			return rule, true
		}
	}
	return StackDeltaRule{}, false
}

// AppendExtRule appends the UnwindInfo as StackDeltaExtRule to the entries.
func AppendExtRule(entries []StackDeltaRule, info UnwindInfo) []StackDeltaRule {
	index := len(entries)
	entries = append(entries, StackDeltaRule{}, StackDeltaRule{})
	*(*StackDeltaExtRule)(unsafe.Pointer(&entries[index])) = StackDeltaExtRule{
		Flags:      info.Flags,
		BaseReg:    info.BaseReg,
		AuxBaseReg: info.AuxBaseReg,
		Param:      info.Param,
		AuxParam:   info.AuxParam,
	}
	return entries
}

// ruleLR is the StackDeltaRule of UnwindInfoLR: the aarch64 function entry rule.
var ruleLR, _ = NewEncoder(elf.EM_AARCH64).Rule(UnwindInfoLR)

// merge returns the StackDeltaRule that covers two consecutive stack deltas
// addrDiff bytes apart, if they can be merged to one.
func (e Encoder) merge(first, second StackDeltaRule, addrDiff uint64) (StackDeltaRule, bool) {
	switch e.arch {
	case elf.EM_X86_64:
		// A push or pop instruction: these are one or two bytes.
		if addrDiff > 2 || first.Flags != second.Flags || first.AuxParam != second.AuxParam {
			break
		}
		switch int64(second.Param) - int64(first.Param) {
		case 8:
			first.Merge = uint8(addrDiff)
			return first, true
		case -8:
			first.Merge = uint8(addrDiff) | support.DeltaMergeNegative
			return first, true
		}
	case elf.EM_AARCH64:
		// The function entry rule followed by the frame setup.
		if first == ruleLR && second != ruleLR && (addrDiff == 4 || addrDiff == 8) {
			second.Merge = uint8(addrDiff / 4)
			return second, true
		}
	}
	return StackDeltaRule{}, false
}

// MergedDelta is a stack delta of a basic block after merging.
type MergedDelta struct {
	// Addr is the address of the stack delta, and Info its unwind info.
	Addr uint64
	Info UnwindInfo
	// Rule is valid if IsRule is set. If Rule.Merge is set, it covers also the
	// following stack delta at EndAddr.
	Rule    StackDeltaRule
	IsRule  bool
	EndAddr uint64
	// EndInfo is the unwind info in effect after this stack delta.
	EndInfo UnwindInfo
}

// ForEachDelta calls fn for the stack deltas of the basic block after merging.
func (e Encoder) ForEachDelta(bb *BasicBlock, fn func(delta MergedDelta) error) error {
	var nextRule StackDeltaRule
	var nextIsRule bool
	if len(bb.Deltas) > 0 {
		nextRule, nextIsRule = e.Rule(bb.Deltas[0].Info)
	}
	for index := 0; index < len(bb.Deltas); index++ {
		info := bb.Deltas[index].Info
		delta := MergedDelta{
			Addr:    bb.Start + uint64(bb.Deltas[index].Offset),
			Info:    info,
			Rule:    nextRule,
			IsRule:  nextIsRule,
			EndInfo: info,
		}
		if index+1 < len(bb.Deltas) {
			next := bb.Deltas[index+1]
			nextAddr := bb.Start + uint64(next.Offset)
			nextRule, nextIsRule = e.Rule(next.Info)
			// Do not merge across 64kB pages: a page has a single fallback unwind info.
			if delta.IsRule && nextIsRule && nextAddr > delta.Addr &&
				delta.Addr>>support.StackDeltaPageBits == nextAddr>>support.StackDeltaPageBits {
				if rule, ok := e.merge(delta.Rule, nextRule, nextAddr-delta.Addr); ok {
					delta.Rule, delta.EndAddr, delta.EndInfo = rule, nextAddr, next.Info
					index++
					if index+1 < len(bb.Deltas) {
						nextRule, nextIsRule = e.Rule(bb.Deltas[index+1].Info)
					}
				}
			}
		}
		if err := fn(delta); err != nil {
			return err
		}
	}
	return nil
}
