// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
)

type identityReaderAt func([]byte, int64) (int, error)

func (r identityReaderAt) ReadAt(p []byte, off int64) (int, error) { return r(p, off) }

func newIdentityTestInstance(t *testing.T) (*hotspotInstance, *hotspotMethod, []byte) {
	t.Helper()
	d := &hotspotData{}
	_, err := d.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{unsigned5X: 1}
		v.vmStructs.ConstMethod.Sizeof = 16
		return v, nil
	})
	require.NoError(t, err)

	mem := make([]byte, 1024)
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
	return ii, m, mem
}

func interpretedIdentityFrame(check uint32) libpf.EbpfFrame {
	f := libpf.NewEbpfFrame(libpf.HotSpotFrame, 0, 3, 0)
	f[1] = 0x100
	f[2] = uint64(support.FrameHotspotInterpreter)<<60 | uint64(check)
	return f
}

func TestInterpretedMethodCacheHitAvoidsRemoteRead(t *testing.T) {
	ii, m, _ := newIdentityTestInstance(t)
	ii.rm.ReaderAt = identityReaderAt(func([]byte, int64) (int, error) {
		return 0, errors.New("unexpected remote read on cache hit")
	})

	got, err := ii.getInterpretedMethod(0x100, 0x200>>3)
	require.NoError(t, err)
	assert.Same(t, m, got)

	var frames libpf.Frames
	require.NoError(t, ii.Symbolize(interpretedIdentityFrame(0x200>>3), &frames, libpf.FrameMapping{}))
	require.Len(t, frames, 1)
	assert.Equal(t, m.methodName, frames[0].Value().FunctionName)
}

func TestInterpretedMethodRejectsEvictedUncachedMethod(t *testing.T) {
	ii, _, mem := newIdentityTestInstance(t)
	ii.addrToMethod.Purge()
	binary.LittleEndian.PutUint64(mem[0x100:], 0x280)

	var frames libpf.Frames
	err := ii.Symbolize(interpretedIdentityFrame(0x200>>3), &frames, libpf.FrameMapping{})
	require.Error(t, err)
	assert.Empty(t, frames)
	_, cached := ii.addrToMethod.Get(0x100)
	assert.False(t, cached)
}

func TestInterpretedMethodEvictsStaleCacheAndReloads(t *testing.T) {
	ii, m, mem := newIdentityTestInstance(t)
	binary.LittleEndian.PutUint64(mem[0x100:], 0x280)

	got, err := ii.getInterpretedMethod(0x100, 0x280>>3)
	require.NoError(t, err)
	assert.NotSame(t, m, got)
	assert.Equal(t, libpf.Address(0x280), got.constMethodAddr)

	cached, ok := ii.addrToMethod.Get(0x100)
	require.True(t, ok)
	assert.Same(t, got, cached)
}

func TestInterpretedMethodPropagatesReadFailures(t *testing.T) {
	for _, failure := range []error{syscall.EPERM, syscall.EACCES, syscall.EIO} {
		ii, _, mem := newIdentityTestInstance(t)
		ii.addrToMethod.Purge()
		base := bytes.NewReader(mem)
		ii.rm.ReaderAt = identityReaderAt(func(p []byte, off int64) (int, error) {
			if off == 0x100 {
				return 0, failure
			}
			return base.ReadAt(p, off)
		})

		var frames libpf.Frames
		err := ii.Symbolize(interpretedIdentityFrame(0x200>>3), &frames, libpf.FrameMapping{})
		require.ErrorIs(t, err, failure)
		assert.Empty(t, frames)
		_, cached := ii.addrToMethod.Get(0x100)
		assert.False(t, cached)
	}
}

func TestInterpretedMethodRejectsTOCTOUReplacement(t *testing.T) {
	// read 1 = initial check, read 2 = getMethod read, read 3 = post-load recheck.
	for _, tc := range []struct {
		name        string
		swapAtRead  int
		replacement libpf.Address
	}{
		{"during_getMethod", 2, 0x280},
		{"after_getMethod_nonzero", 3, 0x300},
		{"after_getMethod_null", 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ii, _, mem := newIdentityTestInstance(t)
			ii.addrToMethod.Purge()
			base := bytes.NewReader(mem)
			reads := 0
			ii.rm.ReaderAt = identityReaderAt(func(p []byte, off int64) (int, error) {
				if off != 0x100 {
					return base.ReadAt(p, off)
				}
				reads++
				ptr := uint64(0x200)
				if reads == tc.swapAtRead {
					ptr = uint64(tc.replacement)
				}
				binary.LittleEndian.PutUint64(p, ptr)
				return len(p), nil
			})

			_, err := ii.getInterpretedMethod(0x100, 0x200>>3)
			require.Error(t, err)
			_, ok := ii.addrToMethod.Get(0x100)
			assert.False(t, ok, "unvalidated cache entry retained after race")
		})
	}
}

func TestInterpretedMethodZeroTokenAndTruncatedCheck(t *testing.T) {
	ii, m, _ := newIdentityTestInstance(t)
	ptr := libpf.Address(1 << 35)
	m.constMethodAddr = ptr

	// Cache hit with truncated zero token performs zero remote reads.
	ii.rm.ReaderAt = identityReaderAt(func([]byte, int64) (int, error) {
		return 0, errors.New("unexpected remote read on zero-token cache hit")
	})
	got, err := ii.getInterpretedMethod(0x100, 0)
	require.NoError(t, err)
	assert.Same(t, m, got)

	// Cache miss with truncated zero token succeeds on matching live pointer, fails on mismatch.
	ii.addrToMethod.Purge()
	mem := make([]byte, 1024)
	base := bytes.NewReader(mem)
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, off int64) (int, error) {
		if off == 0x100 {
			binary.LittleEndian.PutUint64(p, uint64(ptr))
			return len(p), nil
		}
		if off >= int64(ptr) {
			return base.ReadAt(p, 0x200+(off-int64(ptr)))
		}
		return base.ReadAt(p, off)
	})
	got, err = ii.getInterpretedMethod(0x100, 0)
	require.NoError(t, err)
	assert.Equal(t, ptr, got.constMethodAddr)

	_, err = ii.getInterpretedMethod(0x100, 1)
	require.Error(t, err)
}

func TestInterpretedMethodRejectsNullOverflowAndRecheckFailure(t *testing.T) {
	ii, _, _ := newIdentityTestInstance(t)
	ii.addrToMethod.Purge()
	ii.rm.ReaderAt = bytes.NewReader(make([]byte, 1024))
	_, err := ii.getInterpretedMethod(0x100, 0)
	require.Error(t, err)

	ii.d.Get().vmStructs.Method.ConstMethod = 8
	_, err = ii.getInterpretedMethod(libpf.Address(math.MaxInt64-3), 0)
	require.Error(t, err)

	ii, _, mem := newIdentityTestInstance(t)
	ii.addrToMethod.Purge()
	base := bytes.NewReader(mem)
	reads := 0
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, off int64) (int, error) {
		if off != 0x100 {
			return base.ReadAt(p, off)
		}
		reads++
		if reads >= 3 {
			return 0, syscall.EACCES
		}
		binary.LittleEndian.PutUint64(p, 0x200)
		return len(p), nil
	})
	_, err = ii.getInterpretedMethod(0x100, 0x200>>3)
	require.ErrorIs(t, err, syscall.EACCES)
	_, cached := ii.addrToMethod.Get(0x100)
	assert.False(t, cached)
}

func TestInterpretedMethodBiasEOFAndShortRead(t *testing.T) {
	// Cache hit honors Bias with zero remote reads.
	ii, m, _ := newIdentityTestInstance(t)
	ii.rm.Bias = 0x1000
	ii.rm.ReaderAt = identityReaderAt(func([]byte, int64) (int, error) {
		return 0, errors.New("unexpected remote read on biased cache hit")
	})
	got, err := ii.getInterpretedMethod(0x100, 0x1200>>3)
	require.NoError(t, err)
	assert.Same(t, m, got)

	// Cache miss honors Bias and loads the biased ConstMethod pointer.
	ii.addrToMethod.Purge()
	mem := make([]byte, 1024)
	binary.LittleEndian.PutUint64(mem[0x100:], 0x1200)
	ii.rm.ReaderAt = bytes.NewReader(mem)
	got, err = ii.getInterpretedMethod(0x100, 0x1200>>3)
	require.NoError(t, err)
	assert.Equal(t, libpf.Address(0x200), got.constMethodAddr)

	// readConstMethodAddr accepts a full 8-byte read paired with io.EOF.
	ii.rm.Bias = 0
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		binary.LittleEndian.PutUint64(p, 0x200)
		return len(p), io.EOF
	})
	ptr, err := ii.readConstMethodAddr(0x100)
	require.NoError(t, err)
	assert.Equal(t, libpf.Address(0x200), ptr)

	// Short read fails closed with io.ErrUnexpectedEOF.
	ii.addrToMethod.Purge()
	ii.rm.ReaderAt = identityReaderAt(func(p []byte, _ int64) (int, error) {
		p[0] = 0x80
		return 1, nil
	})
	_, err = ii.getInterpretedMethod(0x100, 0)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
