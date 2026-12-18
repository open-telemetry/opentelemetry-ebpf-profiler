// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot

import (
	"bytes"
	"encoding/binary"
	"io"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
)

type identityReaderAt func([]byte, int64) (int, error)

func (r identityReaderAt) ReadAt(p []byte, off int64) (int, error) { return r(p, off) }

func newIdentityTestInstance(t *testing.T) (*hotspotInstance, *hotspotMethod) {
	t.Helper()
	d := &hotspotData{}
	_, err := d.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{unsigned5X: 1}
		v.vmStructs.ConstMethod.Sizeof = 16
		return v, nil
	})
	require.NoError(t, err)

	mem := make([]byte, 0x208)
	binary.LittleEndian.PutUint64(mem[0x100:], 0x200)
	inst, err := d.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: bytes.NewReader(mem)})
	require.NoError(t, err)

	ii := inst.(*hotspotInstance)
	m := &hotspotMethod{
		constMethodAddr: 0x200,
		methodName:      libpf.Intern("fixture.leaf"),
		bytecodeSize:    16,
		lineTable:       []byte{0},
	}
	ii.addrToMethod.Add(0x100, m)
	return ii, m
}

func interpretedIdentityFrame(check uint32) libpf.EbpfFrame {
	f := libpf.NewEbpfFrame(libpf.HotSpotFrame, 0, 3, 0)
	f[1] = 0x100
	f[2] = uint64(support.FrameHotspotInterpreter)<<60 | uint64(check)
	return f
}

func TestInterpretedMethodRejectsReusedAddress(t *testing.T) {
	ii, _ := newIdentityTestInstance(t)
	mem := make([]byte, 1024)
	binary.LittleEndian.PutUint64(mem[0x100:], 0x280)
	ii.rm.ReaderAt = bytes.NewReader(mem)

	var frames libpf.Frames
	err := ii.Symbolize(interpretedIdentityFrame(0x200>>3), &frames, libpf.FrameMapping{})
	require.Error(t, err)
	require.Empty(t, frames)
}

func TestInterpretedMethodPropagatesReadFailures(t *testing.T) {
	for _, failure := range []error{syscall.EPERM, syscall.EACCES, syscall.EIO} {
		ii, _ := newIdentityTestInstance(t)
		ii.rm.ReaderAt = identityReaderAt(func([]byte, int64) (int, error) { return 0, failure })

		var frames libpf.Frames
		err := ii.Symbolize(interpretedIdentityFrame(0x200>>3), &frames, libpf.FrameMapping{})
		require.ErrorIs(t, err, failure)
		require.Empty(t, frames)
	}
}

func TestInterpretedMethodChecksCacheAndRechecksLivePointer(t *testing.T) {
	ii, m := newIdentityTestInstance(t)
	got, err := ii.getInterpretedMethod(0x100, 0x200>>3)
	require.NoError(t, err)
	require.Same(t, m, got)

	mem := make([]byte, 1024)
	binary.LittleEndian.PutUint64(mem[0x100:], 0x280)
	ii.rm.ReaderAt = bytes.NewReader(mem)
	got, err = ii.getInterpretedMethod(0x100, 0x280>>3)
	require.NoError(t, err)
	require.NotSame(t, m, got)
	require.Equal(t, libpf.Address(0x280), got.constMethodAddr)

	for _, changed := range []libpf.Address{0x300, 0} {
		ii, _ := newIdentityTestInstance(t)
		reads := 0
		ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
			reads++
			ptr := uint64(0x200)
			if reads > 1 {
				ptr = uint64(changed)
			}
			binary.LittleEndian.PutUint64(p, ptr)
			return len(p), nil
		})
		_, err := ii.getInterpretedMethod(0x100, 0x200>>3)
		require.Error(t, err)
		_, ok := ii.addrToMethod.Get(0x100)
		require.False(t, ok, "unvalidated cache entry retained after race")
	}
}

func TestInterpretedMethodZeroTokenAndTruncatedCheck(t *testing.T) {
	ii, m := newIdentityTestInstance(t)
	ptr := libpf.Address(1 << 35)
	m.constMethodAddr = ptr
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		binary.LittleEndian.PutUint64(p, uint64(ptr))
		return len(p), nil
	})

	got, err := ii.getInterpretedMethod(0x100, 0)
	require.NoError(t, err)
	require.Same(t, m, got)

	_, err = ii.getInterpretedMethod(0x100, 1)
	require.Error(t, err)
}

func TestInterpretedMethodRejectsNullOverflowAndEndReadFailure(t *testing.T) {
	ii, _ := newIdentityTestInstance(t)
	ii.rm.ReaderAt = bytes.NewReader(make([]byte, 1024))
	_, err := ii.getInterpretedMethod(0x100, 0)
	require.Error(t, err)

	ii.d.Get().vmStructs.Method.ConstMethod = 8
	_, err = ii.getInterpretedMethod(libpf.Address(^uint64(0)-3), 0)
	require.Error(t, err)

	ii, _ = newIdentityTestInstance(t)
	reads := 0
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		reads++
		if reads > 1 {
			return 0, syscall.EACCES
		}
		binary.LittleEndian.PutUint64(p, 0x200)
		return len(p), nil
	})
	_, err = ii.getInterpretedMethod(0x100, 0x200>>3)
	require.ErrorIs(t, err, syscall.EACCES)
}

func TestInterpretedMethodHonorsRemoteBiasAndRejectsShortRead(t *testing.T) {
	ii, m := newIdentityTestInstance(t)
	ii.rm.Bias = 0x1000
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		binary.LittleEndian.PutUint64(p, 0x1200)
		return len(p), nil
	})

	got, err := ii.getInterpretedMethod(0x100, 0x1200>>3)
	require.NoError(t, err)
	require.Same(t, m, got)

	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		p[0] = 0x80
		return 1, nil
	})
	_, err = ii.getInterpretedMethod(0x100, 0)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
