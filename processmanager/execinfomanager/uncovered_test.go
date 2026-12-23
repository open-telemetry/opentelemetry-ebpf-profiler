// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/support"
)

type fakeEbpfHandler struct {
	pmebpf.EbpfHandler
	capturedDeltas    []pmebpf.StackDelta
	capturedPageDescs []pmebpf.StackDeltaPageDesc
	capturedRules     []sdtypes.StackDeltaRule
	capturedFirstPage uint64
}

func (f *fakeEbpfHandler) UpdateExeIDToStackDeltas(
	_ host.FileID,
	deltas []pmebpf.StackDelta,
	pageDescs []pmebpf.StackDeltaPageDesc,
	rules []sdtypes.StackDeltaRule,
	firstPage uint64,
) (uint32, error) {
	f.capturedDeltas = append([]pmebpf.StackDelta(nil), deltas...)
	f.capturedPageDescs = append([]pmebpf.StackDeltaPageDesc(nil), pageDescs...)
	f.capturedRules = append([]sdtypes.StackDeltaRule(nil), rules...)
	f.capturedFirstPage = firstPage
	return uint32(1 + len(pageDescs) + len(rules) + (len(deltas)+1)/2), nil
}

// resolveSimulatedDelta mirrors get_stack_delta in support/ebpf/native_stack_trace.h
// (including firstPage/numPages bounds, page fallbackInfo, and pair binary search)
// so tests assert the exact unwind command seen by eBPF for any sampled PC.
func (f *fakeEbpfHandler) resolveSimulatedDelta(pc uint64) uint16 {
	invalidCmd := uint16(support.DeltaCommandFlag | support.UnwindCommandInvalid)
	page := pc >> support.StackDeltaPageBits
	if page < f.capturedFirstPage || page-f.capturedFirstPage >= uint64(len(f.capturedPageDescs)) {
		return invalidCmd
	}

	desc := f.capturedPageDescs[page-f.capturedFirstPage]
	if desc.NumPairs == 0 {
		return desc.FallbackInfo
	}

	firstPairBase := uint32(1 + len(f.capturedPageDescs) + len(f.capturedRules))
	relFirstPair := desc.FirstPair - firstPairBase
	startIdx := int(relFirstPair * 2)
	endIdx := startIdx + int(desc.NumPairs*2)
	pageDeltas := f.capturedDeltas[startIdx:endIdx]

	addrLow := uint16(pc)
	if addrLow < pageDeltas[0].AddrLow {
		return desc.FallbackInfo
	}
	best := pageDeltas[0].UnwindInfo
	for _, d := range pageDeltas {
		if addrLow >= d.AddrLow {
			best = d.UnwindInfo
		} else {
			break
		}
	}
	return best
}

// T1: Verify multi-PT_LOAD segment boundary classification across all edge cases:
//   - PC before first page / before first valid FDE (even inside seg1) -> INVALID
//   - Explicit DWARF decode error inside FDE -> INVALID
//   - Inter-block gap > MinimumGap inside seg1 -> UNCOVERED
//   - Trailing gap of seg1 -> UNCOVERED until seg1.end, then INVALID in hole
//   - Wholly uncovered intermediate segment [0x2800, 0x3000) -> UNCOVERED
//   - Short segment [0x3400, 0x340f) (width == MinimumGap) -> INVALID
//   - Prefix [0x4000, 0x4100) of subsequent segment seg2 (e.g. PC 0x4050) -> UNCOVERED
//   - End of last block within MinimumGap of seg2.end -> INVALID
//   - Third segment after last FDE formed by two adjacent ranges [0x6000, 0x6008) +
//     [0x6008, 0x6800) coalesced by normalizeExecRanges -> UNCOVERED, then INVALID at 0x6800
//   - Multi-64KiB-page uncovered segment [0x10000, 0x35000) -> UNCOVERED across delta-free
//     intermediate pages via FallbackInfo, then INVALID at 0x35000 and beyond.
func TestLoadDeltasMultiPTLoadBoundariesAndInvalidPreserved(t *testing.T) {
	fake := &fakeEbpfHandler{}
	state := executableInfoManagerState{
		ebpf: fake,
	}

	normalInfo := sdtypes.UnwindInfo{
		BaseReg: support.UnwindRegSp,
		Param:   8,
	}

	// Intentionally unsorted, containing an empty range, an overlapping range, and
	// two adjacent ranges ([0x6000, 0x6008) + [0x6008, 0x6800)) to exercise
	// normalizeExecRanges alongside multi-segment gap splitting.
	execRanges := []execRange{
		{start: 0x4000, end: 0x5000},   // seg2: contains block3 at [0x4100, 0x4ff8)
		{start: 0x1000, end: 0x1900},   // seg1 part A
		{start: 0x1800, end: 0x2000},   // seg1 part B (overlaps part A -> [0x1000, 0x2000))
		{start: 0x2800, end: 0x3000},   // segMid: wholly uncovered intermediate segment
		{start: 0x3400, end: 0x340f},   // segShort: 15 bytes (<= MinimumGap) -> stays INVALID
		{start: 0x3900, end: 0x3900},   // empty range -> ignored
		{start: 0x6000, end: 0x6008},   // seg3 part A (8 bytes alone, but adjacent to part B)
		{start: 0x6008, end: 0x6800},   // seg3 part B (coalesces to [0x6000, 0x6800) > MinimumGap)
		{start: 0x10000, end: 0x35000}, // segMultiPage: wholly uncovered across 64KiB pages 1..3
	}

	intervals := &sdtypes.IntervalData{
		NumDeltas: 4,
		Blocks: []*sdtypes.BasicBlock{
			{
				Start: 0x1200,
				End:   0x1240,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0x0, Info: normalInfo},
					// Explicit DWARF decode error inside an FDE must stay INVALID.
					{Offset: 0x20, Info: sdtypes.UnwindInfoInvalid},
				},
			},
			{
				// Inter-block gap [0x1240, 0x1400) inside seg1 -> UNCOVERED.
				// Gap [0x1500, 0x4100) crosses seg1 tail, segMid, segShort, and seg2 prefix!
				Start: 0x1400,
				End:   0x1500,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0x0, Info: normalInfo},
				},
			},
			{
				// Inside seg2, ending within MinimumGap (8 bytes) of seg2.end (0x5000) -> INVALID,
				// followed by seg3 [0x6000, 0x6800) and segMultiPage [0x10000, 0x35000).
				Start: 0x4100,
				End:   0x4ff8,
				Deltas: sdtypes.StackDeltaArray{
					{Offset: 0x0, Info: normalInfo},
				},
			},
		},
	}

	numEntries, err := state.loadDeltas(host.FileID(0x1234), intervals, execRanges)
	require.NoError(t, err)
	require.Positive(t, numEntries)

	uncoveredCmd := uint16(support.DeltaCommandFlag | support.UnwindCommandUncovered)
	invalidCmd := uint16(support.DeltaCommandFlag | support.UnwindCommandInvalid)

	require.NotEmpty(t, fake.capturedPageDescs)
	require.Equal(t, invalidCmd, fake.capturedPageDescs[0].FallbackInfo,
		"first page fallback for PCs before first valid address must remain INVALID")

	cases := []struct {
		name string
		pc   uint64
		want uint16
	}{
		{"before first valid FDE inside seg1 (first-page fallback)", 0x1100, invalidCmd},
		{"explicit DWARF UnwindInfoInvalid inside FDE", 0x1225, invalidCmd},
		{"inter-block gap inside seg1", 0x1280, uncoveredCmd},
		{"trailing executable tail of seg1", 0x1850, uncoveredCmd},
		{"non-executable hole between seg1 and segMid", 0x2200, invalidCmd},
		{"wholly uncovered intermediate segment segMid", 0x2900, uncoveredCmd},
		{"non-executable hole between segMid and segShort", 0x3200, invalidCmd},
		{"segment shorter than or equal to MinimumGap", 0x3405, invalidCmd},
		{"non-executable hole between segShort and seg2", 0x3800, invalidCmd},
		{"uncovered prefix of second segment seg2 (PC 0x4050)", 0x4050, uncoveredCmd},
		{"end of block within MinimumGap of seg2 end", 0x4ffc, invalidCmd},
		{"non-executable hole between seg2 and seg3", 0x5500, invalidCmd},
		{"coalesced third uncovered segment after last FDE", 0x6400, uncoveredCmd},
		{"non-executable hole after seg3", 0x6900, invalidCmd},
		{"multi-page uncovered segment on page 1", 0x18000, uncoveredCmd},
		{"multi-page uncovered segment on delta-free middle page 2", 0x25000, uncoveredCmd},
		{"multi-page uncovered segment on page 3 before end", 0x34000, uncoveredCmd},
		{"past end of multi-page uncovered segment on page 3", 0x35000, invalidCmd},
		{"PC outside all pages beyond last segment", 0x50000, invalidCmd},
	}

	for _, tc := range cases {
		require.Equalf(t, tc.want, fake.resolveSimulatedDelta(tc.pc),
			"%s (PC=0x%x)", tc.name, tc.pc)
	}

	// Verify normal covered PCs still resolve to a non-command rule index.
	for _, coveredPC := range []uint64{0x1205, 0x1410, 0x4200} {
		got := fake.resolveSimulatedDelta(coveredPC)
		require.Zero(t, got&support.DeltaCommandFlag,
			"covered PC 0x%x must resolve to a valid unwind rule index, got 0x%x", coveredPC, got)
	}

	// Verify near-MaxUint64 FDE/segment bounds do not wrap uint64 addition into a false UNCOVERED gap.
	nearMaxFake := &fakeEbpfHandler{}
	nearMaxState := executableInfoManagerState{ebpf: nearMaxFake}
	const nearMaxBase = ^uint64(0) - 0x20
	_, err = nearMaxState.loadDeltas(
		host.FileID(0x5678),
		&sdtypes.IntervalData{
			NumDeltas: 2,
			Blocks: []*sdtypes.BasicBlock{
				{
					Start:  nearMaxBase,
					End:    ^uint64(0) - 10, // width to next block is 5 (<= MinimumGap), cur+15 would wrap!
					Deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: normalInfo}},
				},
				{
					Start:  ^uint64(0) - 5,
					End:    ^uint64(0) - 1, // trailing seg width is 1 (<= MinimumGap), cur+15 would wrap!
					Deltas: sdtypes.StackDeltaArray{{Offset: 0, Info: normalInfo}},
				},
			},
		},
		[]execRange{{start: nearMaxBase, end: ^uint64(0)}},
	)
	require.NoError(t, err)
	for _, d := range nearMaxFake.capturedDeltas {
		require.NotEqual(t, uncoveredCmd, d.UnwindInfo,
			"near-MaxUint64 short gap must never wrap into UNCOVERED (delta at 0x%x)", d.AddrLow)
	}
}

// T2: Verify synchronized once-per-loaded-FileID deduplication under concurrency,
// descriptive fileName handling, and graceful handling of unknown FileIDs.
func TestReportUncoveredFileConcurrentDedupAndUnknown(t *testing.T) {
	fileA := host.FileID(0xaaaaaaaaaaaaaaaa)
	fileB := host.FileID(0xbbbbbbbbbbbbbbbb)
	fileUnknown := host.FileID(0xcccccccccccccccc)

	mgr := &ExecutableInfoManager{
		state: xsync.NewRWMutex(executableInfoManagerState{
			executables: map[host.FileID]*entry{
				fileA: {fileName: "/usr/lib/libexample_a.so", rc: 2},
				fileB: {fileName: "/usr/lib/libexample_b.so", rc: 1},
			},
			unusedExecutables: map[host.FileID]time.Time{},
		}),
	}

	// Unknown / unloaded FileID must not panic and must return false.
	require.False(t, mgr.ReportUncoveredFile(fileUnknown))

	// 32 goroutines concurrently reporting the same FileID: exactly one must win.
	const goroutines = 32
	var reportedCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range goroutines {
		wg.Go(func() {
			<-start
			if mgr.ReportUncoveredFile(fileA) {
				reportedCount.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	require.Equal(t, int32(1), reportedCount.Load(),
		"concurrent ReportUncoveredFile calls for the same FileID must report exactly once")

	// Subsequent call on fileA remains deduplicated.
	require.False(t, mgr.ReportUncoveredFile(fileA))

	// Distinct FileID is reported independently, once.
	require.True(t, mgr.ReportUncoveredFile(fileB))
	require.False(t, mgr.ReportUncoveredFile(fileB))
}
