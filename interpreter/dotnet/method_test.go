// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"encoding/json"
	"math/bits"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// encodeNibbles encodes values like the runtime's NibbleWriter::WriteEncodedU32.
func encodeNibbles(vals ...uint32) []byte {
	var nibbles []byte
	for _, v := range vals {
		n := max(1, (bits.Len32(v)+2)/3)
		for i := n - 1; i >= 0; i-- {
			nibble := byte(v>>(3*i)) & 7
			if i > 0 {
				nibble |= 8
			}
			nibbles = append(nibbles, nibble)
		}
	}
	out := make([]byte, (len(nibbles)+1)/2)
	for i, n := range nibbles {
		out[i/2] |= n << (4 * (i % 2))
	}
	return out
}

// encodeBounds encodes bounds like the runtime's CompressDebugInfo::CompressBoundaries.
func encodeBounds(sourceBits uint, entries []bound) []byte {
	if sourceBits == 0 {
		vals := []uint32{uint32(len(entries))}
		prev := uint32(0)
		for _, e := range entries {
			vals = append(vals, e.nativeOffset-prev, uint32(e.ilOffset-mappingTypeMaxValue),
				e.sourceFlags)
			prev = e.nativeOffset
		}
		return encodeNibbles(vals...)
	}

	const nativeBits, ilBits = 9, 11
	out := encodeNibbles(uint32(len(entries)), nativeBits-1, ilBits-1)
	var packed []byte
	pos := uint(0)
	put := func(val uint32, n uint) {
		for i := range n {
			if pos%8 == 0 {
				packed = append(packed, 0)
			}
			packed[pos/8] |= byte(val>>i&1) << (pos % 8)
			pos++
		}
	}
	prev := uint32(0)
	for _, e := range entries {
		source := uint32(0)
		if e.sourceFlags&sourceTypeCallInstruction != 0 {
			source |= 1
		}
		if e.sourceFlags&sourceTypeStackEmpty != 0 {
			source |= 2
		}
		if e.sourceFlags&sourceTypeAsync != 0 {
			source |= 4
		}
		put(source, sourceBits)
		put(e.nativeOffset-prev, nativeBits)
		put(uint32(e.ilOffset-mappingTypeMaxValue), ilBits)
		prev = e.nativeOffset
	}
	return append(out, packed...)
}

func TestReadDebugInfo(t *testing.T) {
	entries := []bound{
		{0, mappingTypeProlog, sourceTypeStackEmpty},
		{10, 0, sourceTypeStackEmpty},
		{40, 5, sourceTypeCallInstruction},
		{300, 0x123, sourceTypeStackEmpty | sourceTypeCallInstruction},
		{320, mappingTypeEpilog, sourceTypeStackEmpty},
	}
	other := []bound{{0, 0x55, sourceTypeCallInstruction}, {400, 0x66, 0}}
	vars := bytes.Repeat([]byte{0xee}, 21)
	const numLocals = 3
	patchpoint := bytes.Repeat([]byte{0xdd}, 32+numLocals*4)
	copy(patchpoint[8:], []byte{numLocals, 0, 0, 0})

	concat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	size := func(b []byte) uint32 { return uint32(len(b)) }

	nibble := encodeBounds(0, entries)
	packed2, packed2Other := encodeBounds(2, entries), encodeBounds(2, other)
	packed3, packed3Other := encodeBounds(3, entries), encodeBounds(3, other)

	tests := map[string]struct {
		chunkHeader bool
		sourceBits  uint
		data        []byte
	}{
		"dotnet9": {false, 0, concat([]byte{0},
			encodeNibbles(size(nibble), size(vars)), nibble, vars)},
		"dotnet9 patchpoint": {false, 0, concat([]byte{extraDebugInfoPatchPoint}, patchpoint,
			encodeNibbles(size(nibble), size(vars)), nibble, vars)},
		"dotnet10": {false, 2, concat([]byte{0},
			encodeNibbles(size(packed2), size(vars)), packed2, vars)},
		"dotnet10 instrumented": {false, 2, concat([]byte{extraDebugInfoPatchPoint}, patchpoint,
			encodeNibbles(debugInfoHasInstrumentedBounds, size(packed2Other), size(packed2),
				size(vars)), packed2Other, packed2, vars)},
		"dotnet11": {true, 3, concat(
			encodeNibbles(size(packed3), size(vars)), packed3, vars)},
		"dotnet11 fat": {true, 3, concat(
			encodeNibbles(0, size(packed3), size(vars), 0, size(patchpoint), 0, 0),
			packed3, vars, patchpoint)},
		"dotnet11 instrumented": {true, 3, concat(
			encodeNibbles(0, size(packed3Other), size(vars), size(packed3), size(patchpoint), 0, 0),
			packed3Other, vars, packed3, patchpoint)},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cdac := &dotnetCdac{}
			cdac.Types.PatchpointInfo.SizeOf = 32
			cdac.Types.PatchpointInfo.NumberOfLocals = 8
			cdac.debugInfo.chunkHeader = test.chunkHeader
			cdac.debugInfo.boundsSourceBits = test.sourceBits

			// Pad to satisfy the read-ahead
			data := append(test.data, make([]byte, 64)...)
			m := &dotnetMethod{}
			require.NoError(t, m.readDebugInfo(newCachingReader(bytes.NewReader(data), 0, 16), cdac))

			br := newBoundsReader(m.boundsInfo, m.boundsSourceBits)
			require.EqualValues(t, len(entries), br.numEntries)
			for _, expected := range entries {
				b, err := br.next()
				require.NoError(t, err)
				assert.Equal(t, expected, b)
			}

			assert.EqualValues(t, 0, m.mapPCOffsetToILOffset(39, false))
			assert.EqualValues(t, 5, m.mapPCOffsetToILOffset(40, false))
			assert.EqualValues(t, 5, m.mapPCOffsetToILOffset(300, true))
			assert.EqualValues(t, 0x123, m.mapPCOffsetToILOffset(310, true))
		})
	}
}

func TestCallSiteILOffset(t *testing.T) {
	// main.Main of the dotnet11 helloworld test case
	data := encodeBounds(3, []bound{
		{0, mappingTypeProlog, sourceTypeStackEmpty},
		{41, 1, sourceTypeStackEmpty},
		{70, 6, 0},
		{82, 10, sourceTypeStackEmpty},
		{94, 16, sourceTypeStackEmpty},
	})
	m := &dotnetMethod{boundsInfo: data, boundsSourceBits: 3}
	assert.EqualValues(t, 0, m.mapPCOffsetToILOffset(94, true))
	m.noCallSites = true
	assert.EqualValues(t, 10, m.mapPCOffsetToILOffset(94, true))
}

func TestBoundsReaderCorrupt(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":     nil,
		"truncated": encodeBounds(3, []bound{{1, 2, 0}, {3, 4, 0}})[:4],
		"bad width": encodeNibbles(1, 60, 2),
	} {
		t.Run(name, func(t *testing.T) {
			br := newBoundsReader(data, 3)
			_, err := br.next()
			require.Error(t, err)
			m := &dotnetMethod{boundsInfo: data, boundsSourceBits: 3}
			assert.Zero(t, m.mapPCOffsetToILOffset(10, false))
		})
	}
}

func TestContracts(t *testing.T) {
	for name, test := range map[string]struct {
		json        string
		unwinder    uint8
		kind        uint32
		stub        uint
		chunkHeader bool
		unsupported bool
		err         bool
	}{
		"dotnet9":  {`{"ExecutionManager":1}`, support.ProgUnwindDotnet, 5, codeStubFixupPrecode, false, false, false},
		"dotnet10": {`{"ExecutionManager":2}`, support.ProgUnwindDotnet10, 5, codeStubFixupPrecode, false, false, false},
		"dotnet11": {`{"ExecutionManager":"c1","DebugInfo":"c1"}`, support.ProgUnwindDotnet10, 4,
			codeStubFixupPrecode, true, false, false},
		"unknown kind": {`{"ExecutionManager":"c1"}`, support.ProgUnwindDotnet10, 1000,
			codeStubUnknown, false, false, false},
		"new DebugInfo": {`{"ExecutionManager":"c1","DebugInfo":"c2"}`, support.ProgUnwindDotnet10, 9,
			codeStubCallCounting, false, true, false},
		"new ExecutionManager": {json: `{"ExecutionManager":"c2"}`, err: true},
		"missing":              {json: `{}`, err: true},
	} {
		t.Run(name, func(t *testing.T) {
			cdac := dotnetCdac{}
			require.NoError(t, json.Unmarshal([]byte(`{"contracts":`+test.json+`}`), &cdac))
			err := cdac.applyContracts()
			if test.err {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.unwinder, cdac.codeMap.unwinder)
			assert.Equal(t, test.stub, cdac.stubType(test.kind))
			assert.Equal(t, test.chunkHeader, cdac.debugInfo.chunkHeader)
			assert.Equal(t, test.unsupported, cdac.debugInfo.unsupported)
		})
	}

	var cv contractVersion
	for _, spec := range []string{`"n1"`, `"c"`, `"cx"`, `-1`, `4294967295`} {
		require.Error(t, json.Unmarshal([]byte(spec), &cv), spec)
	}
}
