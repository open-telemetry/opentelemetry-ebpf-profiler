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

func newPcDescTestInstance(t *testing.T, stride, pcOff, scopeOff uint) *hotspotInstance {
	t.Helper()
	d := &hotspotData{}
	_, err := d.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{unsigned5X: 1}
		v.vmStructs.PcDesc.Sizeof = stride
		v.vmStructs.PcDesc.PcOffset = pcOff
		v.vmStructs.PcDesc.ScopeDecodeOffset = scopeOff
		return v, nil
	})
	require.NoError(t, err)

	inst, err := d.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: bytes.NewReader(make([]byte, 64))})
	require.NoError(t, err)
	return inst.(*hotspotInstance)
}

func TestHotSpotJITInfoSymbolizePcDescBounds(t *testing.T) {
	t.Run("invalid_layout_returns_error", func(t *testing.T) {
		for _, tc := range []struct {
			stride, pcOff, scopeOff uint
		}{
			{0, 0, 4},
			{8, 6, 0},
			{8, 0, 6},
		} {
			ii := newPcDescTestInstance(t, tc.stride, tc.pcOff, tc.scopeOff)
			var frames libpf.Frames
			ji := &hotspotJITInfo{method: &hotspotMethod{methodName: libpf.Intern("fallback")}, scopesPcs: make([]byte, 8)}
			require.Error(t, ji.symbolize(10, ii, &frames))
			assert.Empty(t, frames)
		}
	})

	t.Run("trailing_partial_bytes_do_not_clobber_sentinel", func(t *testing.T) {
		ii := newPcDescTestInstance(t, 8, 0, 4)
		ii.addrToMethod.Add(0x100, &hotspotMethod{methodName: libpf.Intern("entry"), bytecodeSize: 16, lineTable: []byte{0}})

		// [-1 -> scopeOff 1] followed by 3 trailing partial bytes that would otherwise
		// decode as a phantom (pcDelta=0, scopeOff=0) entry and clobber the sentinel.
		scopesPcs := make([]byte, 11)
		binary.LittleEndian.PutUint32(scopesPcs[0:4], ^uint32(0))
		binary.LittleEndian.PutUint32(scopesPcs[4:8], 1)

		metadata := make([]byte, 8)
		binary.LittleEndian.PutUint64(metadata, 0x100)
		ji := &hotspotJITInfo{
			method:     &hotspotMethod{methodName: libpf.Intern("fallback")},
			scopesPcs:  scopesPcs,
			scopesData: []byte{0x00, 0x01, 0x02, 0x02},
			metadata:   metadata,
		}
		var frames libpf.Frames
		require.NoError(t, ji.symbolize(5, ii, &frames))
		require.Len(t, frames, 1)
		assert.Equal(t, "entry", frames[0].Value().FunctionName.String())
	})
}
