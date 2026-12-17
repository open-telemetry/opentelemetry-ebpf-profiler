// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo // import "go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"

// ARM64 specific code for handling DWARF / stack delta extraction.
// The filename ends with `_aarch64` instead of `_arm64`, so that the code
// can be taken into account regardless of the target build platform.

import (
	"bytes"
	"debug/elf"
	"fmt"

	"golang.org/x/arch/arm64/arm64asm"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfbufio"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
)

const (
	// Aarch64 ABI
	armRegX0  uleb128 = 0
	armRegX1  uleb128 = 1
	armRegX2  uleb128 = 2
	armRegX3  uleb128 = 3
	armRegX4  uleb128 = 4
	armRegX5  uleb128 = 5
	armRegX6  uleb128 = 6
	armRegX7  uleb128 = 7
	armRegX8  uleb128 = 8
	armRegX9  uleb128 = 9
	armRegX10 uleb128 = 10
	armRegX11 uleb128 = 11
	armRegX12 uleb128 = 12
	armRegX13 uleb128 = 13
	armRegX14 uleb128 = 14
	armRegX15 uleb128 = 15
	armRegX16 uleb128 = 16
	armRegX17 uleb128 = 17
	armRegX18 uleb128 = 18
	armRegX19 uleb128 = 19
	armRegX20 uleb128 = 20
	armRegX21 uleb128 = 21
	armRegX22 uleb128 = 22
	armRegX23 uleb128 = 23
	armRegX24 uleb128 = 24
	armRegX25 uleb128 = 25
	armRegX26 uleb128 = 26
	armRegX27 uleb128 = 27
	armRegX28 uleb128 = 28
	armRegFP  uleb128 = 29
	armRegLR  uleb128 = 30
	armRegSP  uleb128 = 31
	armRegPC  uleb128 = 32

	armLastReg uleb128 = iota
)

// newVMRegsARM initializes the vmRegs structure for aarch64.
func newVMRegsARM() vmRegs {
	return vmRegs{
		arch: elf.EM_AARCH64,
		cfa:  vmReg{arch: elf.EM_AARCH64, reg: regUndefined},
		fp:   vmReg{arch: elf.EM_AARCH64, reg: regSame},
		ra:   vmReg{arch: elf.EM_AARCH64, reg: regSame},
	}
}

// getRegNameARM converts register index to a string describing the register
func getRegNameARM(reg uleb128) string {
	switch reg {
	case armRegFP:
		return "fp"
	case armRegLR:
		return "lr"
	case armRegSP:
		return "sp"
	case armRegPC:
		return "pc"
	default:
		if reg < armLastReg {
			return fmt.Sprintf("x%d", reg)
		}
		return fmt.Sprintf("?%d", reg)
	}
}

// regARM returns the address to ARM specific register in vmRegs
func (regs *vmRegs) regARM(ndx uleb128) *vmReg {
	switch ndx {
	case armRegFP:
		return &regs.fp
	case armRegLR:
		return &regs.ra
	default:
		return nil
	}
}

// getUnwindInfo ARM specific part
func (regs *vmRegs) getUnwindInfoARM() sdtypes.UnwindInfo {
	// Is CFA valid?
	// Not sure if this ever occurs on ARM64, it's been observed that the
	// initial CFA opcodes setup CFA to SP.
	if regs.cfa.reg == regUndefined {
		return sdtypes.UnwindInfoStop
	}

	// Undefined RA (aka X30/LR) marks entry point / end-of-stack functions.
	if regs.ra.reg == regUndefined {
		return sdtypes.UnwindInfoStop
	}

	var info sdtypes.UnwindInfo

	// Determine unwind info for stack pointer (CFA)
	// For ARM64, the Analyser output indicated only simple (no deref) register
	// (usually FP and SP, but sometimes x12 as in qpdldecode) based expressions
	// are used for CFA.
	switch regs.cfa.reg {
	case armRegFP:
		info.BaseReg = support.UnwindRegFp
		info.Param = int32(regs.cfa.off)
	case armRegSP:
		info.BaseReg = support.UnwindRegSp
		info.Param = int32(regs.cfa.off)
	}

	// Determine unwind info for return address
	// In order to not increase the EBPF stack deltas map, FP opcode is used
	// to hold RA unwinding information.
	switch regs.ra.reg {
	case regSame:
		// for ARM64:
		// 1) the link register is loaded with RA prior to the call (one can assume
		//    it is valid for a sequence of prolog instructions, prior to its value
		//    being stored into the stack)
		// 2) the link register is restored from the stack (one can assume it is
		//    valid for a sequence of instructions in the function prolog - prior to
		//    the ret instruction itself)
		// thus, the assumption - use UnwindRegLr to instruct native stack unwinder
		// to load RA from link register
		// This is either prolog or epilog sequence, read RA from link register.
		info.AuxBaseReg = support.UnwindRegLr
		info.AuxParam = 0
	case regCFA:
		info.AuxBaseReg = support.UnwindRegCfa
		info.AuxParam = int32(regs.ra.off)
	}
	if regs.ra.reg != regSame && regs.fp.reg == regs.ra.reg && regs.fp.off+8 == regs.ra.off {
		info.Flags |= support.UnwindFlagFrame
	}

	return info
}

func detectEntryARM(code []byte) int {
	// Refer to test cases for the seen assembly dumps.
	// Both, on GLIBC and MUSL there is no FDE for the entry code. This code tries
	// to match both. The main difference is that glibc uses BL (Branch with Link)
	// or a proper function call to maintain frame, and musl uses B (Branch) or
	// a jump so the entry is not seen on traces.

	// Match the prolog for clearing LR/FP
	if len(code) < 32 ||
		!bytes.Equal(code[:8], []byte{0x1d, 0x00, 0x80, 0xd2, 0x1e, 0x00, 0x80, 0xd2}) {
		return 0
	}

	// Search for the second B or BL
	numBranch := 0
	for pos := 8; pos < len(code); pos += 4 {
		inst, err := arm64asm.Decode(code[pos:])
		if err != nil {
			return 0
		}
		switch inst.Op {
		case arm64asm.ADD, arm64asm.ADRP, arm64asm.AND, arm64asm.LDR,
			arm64asm.MOV, arm64asm.MOVK, arm64asm.MOVZ:
			// nop, allowed instruction
		case arm64asm.B, arm64asm.BL:
			numBranch++
			if numBranch == 2 {
				return pos + 4
			}
		default:
			return 0
		}
	}
	return 0
}

// muslAsmFunc describes a handwritten musl function which has no FDE.
type muslAsmFunc struct {
	code   []byte
	size   uint64
	deltas sdtypes.StackDeltaArray
}

var muslAsmFuncsARM = []muslAsmFunc{
	{
		// https://git.musl-libc.org/cgit/musl/tree/src/thread/aarch64/syscall_cp.s?h=v1.2.5
		code: []byte{
			0x00, 0x00, 0x40, 0xb9, // ldr  w0, [x0]
			0x40, 0x01, 0x00, 0x35, // cbnz w0, __cp_cancel
			0xe8, 0x03, 0x01, 0xaa, // mov  x8, x1
			0xe0, 0x03, 0x02, 0xaa, // mov  x0, x2
			0xe1, 0x03, 0x03, 0xaa, // mov  x1, x3
			0xe2, 0x03, 0x04, 0xaa, // mov  x2, x4
			0xe3, 0x03, 0x05, 0xaa, // mov  x3, x5
			0xe4, 0x03, 0x06, 0xaa, // mov  x4, x6
			0xe5, 0x03, 0x07, 0xaa, // mov  x5, x7
			0x01, 0x00, 0x00, 0xd4, // svc  #0
			0xc0, 0x03, 0x5f, 0xd6, // ret
		},
		// Includes the "b __cancel" whose encoding varies
		size:   48,
		deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoLR}},
	},
	{
		// https://git.musl-libc.org/cgit/musl/tree/src/thread/aarch64/clone.s?h=v1.2.5
		code: []byte{
			0x21, 0xec, 0x7c, 0x92, // and  x1, x1, #-16
			0x20, 0x0c, 0xbf, 0xa9, // stp  x0, x3, [x1, #-16]!
			0xe0, 0x03, 0x02, 0x2a, // mov  w0, w2
			0xe2, 0x03, 0x04, 0xaa, // mov  x2, x4
			0xe3, 0x03, 0x05, 0xaa, // mov  x3, x5
			0xe4, 0x03, 0x06, 0xaa, // mov  x4, x6
			0x88, 0x1b, 0x80, 0xd2, // mov  x8, #220
			0x01, 0x00, 0x00, 0xd4, // svc  #0
			0x40, 0x00, 0x00, 0xb4, // cbz  x0, 1f
			0xc0, 0x03, 0x5f, 0xd6, // ret
		},
		// Child code up to its exit syscall, musl 1.2.6+ has one more instruction
		size: 56,
		deltas: sdtypes.StackDeltaArray{
			{Offset: 0, Info: sdtypes.UnwindInfoLR},
			// The child is the thread's root function
			{Offset: 40, Info: sdtypes.UnwindInfoStop},
		},
	},
	{
		// https://git.musl-libc.org/cgit/musl/tree/src/thread/aarch64/__unmapself.s?h=v1.2.5
		code: []byte{
			0xe8, 0x1a, 0x80, 0xd2, // mov  x8, #215
			0x01, 0x00, 0x00, 0xd4, // svc  #0
			0xa8, 0x0b, 0x80, 0xd2, // mov  x8, #93
			0x01, 0x00, 0x00, 0xd4, // svc  #0
		},
		size:   16,
		deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoStop}},
	},
	{
		// __restore_rt
		code:   sigretCodeMap[elf.EM_AARCH64],
		size:   8,
		deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: sdtypes.UnwindInfoSignal}},
	},
}

// matchMuslAsmARM returns basic blocks for the known musl functions in code.
func matchMuslAsmARM(code []byte, vaddr uint64) []sdtypes.BasicBlock {
	var blocks []sdtypes.BasicBlock
	for _, f := range muslAsmFuncsARM {
		pos := bytes.Index(code, f.code)
		if pos < 0 || uint64(len(code)-pos) < f.size {
			continue
		}
		start := vaddr + uint64(pos)
		bb := sdtypes.BasicBlock{Start: start, End: start + f.size}
		for _, d := range f.deltas {
			bb.Deltas.Add(d.Offset, d.Info)
		}
		blocks = append(blocks, bb)
	}
	return blocks
}

// addMuslAsmDeltasARM synthesizes stack deltas for musl's handwritten assembly.
// Only the gaps between the (sorted) basic blocks are inspected.
func (ee *elfExtractor) addMuslAsmDeltasARM() {
	const minGap = 8 // smallest of muslAsmFuncsARM

	var found []sdtypes.BasicBlock
	var ph *pfelf.Prog // usually the same for all gaps
	rdr := pfbufio.Reader{}
	defer rdr.Release()

	end := uint64(0)
	for i, bb := range ee.intervals.Blocks {
		gapStart := end
		end = max(end, bb.End)
		if i == 0 || bb.Start < gapStart+minGap {
			continue
		}
		if ph == nil || gapStart < ph.Vaddr || gapStart >= ph.Vaddr+ph.Memsz {
			ph = ee.file.ProgByVirtualAddress(gapStart)
		}
		if ph == nil || bb.Start > ph.Vaddr+ph.Filesz {
			continue
		}
		size := bb.Start - gapStart
		rdr.InitSlideView(ee.file.Underlying(), int64(ph.Off+gapStart-ph.Vaddr), int64(size))
		code, err := rdr.Peek(int(size))
		if err != nil {
			continue
		}
		found = append(found, matchMuslAsmARM(code, gapStart)...)
	}
	if found != nil {
		for _, bb := range found {
			ee.intervals.Add(bb)
		}
		ee.intervals.Sort()
	}
}
