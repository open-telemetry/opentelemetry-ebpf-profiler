// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

func TestHotSpotJITInfoSymbolizePcDescBounds(t *testing.T) {
	// [-1 -> scopeOff 1] encodes the sentinel entry at pcDelta=-1.
	exactEntry := make([]byte, 8)
	binary.LittleEndian.PutUint32(exactEntry[0:4], ^uint32(0))
	binary.LittleEndian.PutUint32(exactEntry[4:8], 1)

	// Append 3 trailing partial bytes that would otherwise decode as a phantom
	// (pcDelta=0, scopeOff=0) entry and clobber the sentinel.
	trailingPartial := append(append([]byte(nil), exactEntry...), 0, 0, 0)

	metadata := make([]byte, 8)
	binary.LittleEndian.PutUint64(metadata, 0x100)
	rm := remotememory.RemoteMemory{ReaderAt: bytes.NewReader(make([]byte, 64))}

	for _, tc := range []struct {
		name      string
		stride    uint
		pcOff     uint
		scopeOff  uint
		scopesPcs []byte
		want      string
	}{
		{
			name:      "exact_stride_entry",
			stride:    8,
			pcOff:     0,
			scopeOff:  4,
			scopesPcs: exactEntry,
			want:      "entry",
		},
		{
			name:      "trailing_partial_bytes",
			stride:    8,
			pcOff:     0,
			scopeOff:  4,
			scopesPcs: trailingPartial,
			want:      "entry",
		},
		{
			name:      "shorter_than_stride",
			stride:    8,
			pcOff:     0,
			scopeOff:  4,
			scopesPcs: make([]byte, 3),
			want:      "fallback",
		},
		{
			name:      "zero_stride_empty_slice",
			stride:    0,
			pcOff:     0,
			scopeOff:  0,
			scopesPcs: nil,
			want:      "fallback",
		},
		{
			name:      "zero_stride_nonempty_slice",
			stride:    0,
			pcOff:     0,
			scopeOff:  0,
			scopesPcs: exactEntry,
			want:      "fallback",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &hotspotData{}
			_, err := d.GetOrInit(func() (hotspotVMData, error) {
				v := hotspotVMData{unsigned5X: 1}
				v.vmStructs.PcDesc.Sizeof = tc.stride
				v.vmStructs.PcDesc.PcOffset = tc.pcOff
				v.vmStructs.PcDesc.ScopeDecodeOffset = tc.scopeOff
				return v, nil
			})
			require.NoError(t, err)

			inst, err := d.Attach(nil, 0, 0, rm)
			require.NoError(t, err)
			ii := inst.(*hotspotInstance)
			ii.addrToMethod.Add(0x100, &hotspotMethod{
				methodName:   libpf.Intern("entry"),
				bytecodeSize: 16,
				lineTable:    []byte{0},
			})

			ji := &hotspotJITInfo{
				method:     &hotspotMethod{methodName: libpf.Intern("fallback")},
				scopesPcs:  tc.scopesPcs,
				scopesData: []byte{0x00, 0x01, 0x02, 0x02},
				metadata:   metadata,
			}
			var frames libpf.Frames
			require.NoError(t, ji.symbolize(5, ii, &frames))
			require.Len(t, frames, 1)
			assert.Equal(t, tc.want, frames[0].Value().FunctionName.String())
		})
	}
}
