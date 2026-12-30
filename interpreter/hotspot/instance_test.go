// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package hotspot

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

func TestJavaSymbolExtraction(t *testing.T) {
	id := hotspotData{}
	vmd, _ := id.GetOrInit(func() (hotspotVMData, error) {
		vmd := hotspotVMData{}
		vmd.vmStructs.Symbol.Length = 2
		vmd.vmStructs.Symbol.Body = 4
		return vmd, nil
	})

	maxLength := 1024
	sym := make([]byte, vmd.vmStructs.Symbol.Body+uint(maxLength))
	rd := bytes.NewReader(sym)
	rm := remotememory.RemoteMemory{ReaderAt: rd}

	instance, err := id.Attach(nil, 0, 0, rm)
	require.NoError(t, err, "symbol cache failed")
	ii := instance.(*hotspotInstance)

	str := strings.Repeat("a", maxLength)
	copy(sym[vmd.vmStructs.Symbol.Body:], str)
	for i := 0; i <= maxLength; i++ {
		binary.LittleEndian.PutUint16(sym[vmd.vmStructs.Symbol.Length:], uint16(i))
		got := ii.getSymbol(0)
		assert.Equal(t, str[:i], got.String(), "symbol length %d mismatched read", i)
		ii.addrToSymbol.Purge()
	}
}

// TestStubsMapRace verifies there is no data race on concurrent
// read and write access to d.stubs.
func TestStubsMapRace(t *testing.T) {
	const (
		fieldName      = 0
		fieldCodeBegin = 8
	)

	const (
		codeBeginAddr = 0x1000
		numStubs      = 50
		stubSpacing   = 128
		// based on value defined in findStubBounds() in stubs.go
		maxStubLen = 8 * 1024
		blobName   = "StubCode"
	)

	const (
		slotsBase  = 16
		slotsEnd   = slotsBase + numStubs*8
		nameBase   = slotsEnd
		codeBase   = 1024
		bufSize    = codeBase + numStubs*stubSpacing + maxStubLen
		iterations = 500
	)

	buf := make([]byte, bufSize)
	binary.LittleEndian.PutUint64(buf[fieldName:], nameBase)
	binary.LittleEndian.PutUint64(buf[fieldCodeBegin:], codeBeginAddr)
	copy(buf[nameBase:], blobName)

	catchAll := make(map[string]libpf.Address, numStubs)
	for i := range numStubs {
		slot := libpf.Address(slotsBase + i*8)
		stubAddr := uint64(codeBase + i*stubSpacing)
		binary.LittleEndian.PutUint64(buf[slot:], stubAddr)
		catchAll[fmt.Sprintf("_stub_%d", i)] = slot
	}

	rd := bytes.NewReader(buf)
	rm := remotememory.RemoteMemory{ReaderAt: rd}

	id := hotspotData{}
	vmd, _ := id.GetOrInit(func() (hotspotVMData, error) {
		vmd := hotspotVMData{}
		vmd.vmStructs.CodeBlob.Name = fieldName
		vmd.vmStructs.CodeBlob.CodeBegin = fieldCodeBegin
		vmd.vmStructs.StubRoutines.CatchAll = catchAll
		return vmd, nil
	})

	instance, err := id.Attach(nil, 0, 0, rm)
	require.NoError(t, err)
	ii := instance.(*hotspotInstance)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range iterations {
			ii.updateStubMappings(vmd, nil, 0)
		}
	}()
	go func() {
		defer wg.Done()
		for range iterations {
			ii.addrToStubName.Purge()
			ii.getStubName(0, 0)
		}
	}()

	wg.Wait()
}

// TestVMStructsFieldKinds verifies that all vmStructs fields have kinds handled by
// parseIntrospection and forEachItem. Update those functions if this test fails.
func TestVMStructsFieldKinds(t *testing.T) {
	var checkType func(rt reflect.Type, prefix string)
	checkType = func(rt reflect.Type, prefix string) {
		for f := range rt.Fields() {
			fullName := prefix + f.Name
			switch f.Type.Kind() {
			case reflect.Struct:
				checkType(f.Type, fullName+".")
			case reflect.Uint, reflect.Uint64, reflect.Uintptr, reflect.Map:
				// handled by parseIntrospection and forEachItem
			default:
				t.Errorf("unsupported field kind in vmStructs: %s is %v; "+
					"update parseIntrospection and forEachItem to handle it",
					fullName, f.Type.Kind())
			}
		}
	}
	checkType(reflect.TypeOf(hotspotVMData{}.vmStructs), "")
}

// TestUpdateStubMappingsSkipsKnownStubs verifies that a repeated sync does not
// redo the expensive per-stub boundary sweep and does not change tracked stubs.
func TestUpdateStubMappingsSkipsKnownStubs(t *testing.T) {
	const (
		numStubs    = 20
		slotsBase   = 16
		codeBase    = 1024
		stubSpacing = 128
		bufSize     = codeBase + numStubs*stubSpacing + 8*1024
	)

	buf := make([]byte, bufSize)
	catchAll := make(map[string]libpf.Address, numStubs)
	for i := range numStubs {
		slot := libpf.Address(slotsBase + i*8)
		binary.LittleEndian.PutUint64(buf[slot:], uint64(codeBase+i*stubSpacing))
		catchAll[fmt.Sprintf("_stub_%d", i)] = slot
	}

	cr := &countingReaderAt{r: bytes.NewReader(buf)}
	rm := remotememory.RemoteMemory{ReaderAt: cr}

	id := hotspotData{}
	vmd, _ := id.GetOrInit(func() (hotspotVMData, error) {
		vmd := hotspotVMData{}
		vmd.vmStructs.StubRoutines.CatchAll = catchAll
		return vmd, nil
	})
	instance, err := id.Attach(nil, 0, 0, rm)
	require.NoError(t, err)
	ii := instance.(*hotspotInstance)

	ii.updateStubMappings(vmd, nil, 0)
	firstReads := cr.reads
	stubs := ii.stubs.RLock()
	first := maps.Clone(*stubs)
	ii.stubs.RUnlock(&stubs)
	require.Len(t, first, numStubs)

	cr.reads = 0
	ii.updateStubMappings(vmd, nil, 0)
	stubs = ii.stubs.RLock()
	second := maps.Clone(*stubs)
	ii.stubs.RUnlock(&stubs)

	assert.Equal(t, first, second)
	// Second pass only re-reads the stub entry pointers, no boundary sweeps.
	assert.LessOrEqual(t, cr.reads, numStubs)
	assert.Greater(t, firstReads, cr.reads)
}

// newStubSyncInstance creates an instance with numStubs stub slots in a fake memory
// image. Only the first `initial` slots are populated, populate() fills the others.
func newStubSyncInstance(t *testing.T, numStubs, initial int) (
	ii *hotspotInstance, vmd *hotspotVMData, cr *countingReaderAt, populate func(),
) {
	t.Helper()
	const (
		slotsBase   = 16
		codeBase    = 1024
		stubSpacing = 128
	)

	buf := make([]byte, codeBase+numStubs*stubSpacing+8*1024)
	catchAll := make(map[string]libpf.Address, numStubs)
	setSlot := func(i int) {
		binary.LittleEndian.PutUint64(buf[slotsBase+i*8:], uint64(codeBase+i*stubSpacing))
	}
	for i := range numStubs {
		catchAll[fmt.Sprintf("_stub_%d", i)] = libpf.Address(slotsBase + i*8)
		if i < initial {
			setSlot(i)
		}
	}

	cr = &countingReaderAt{r: bytes.NewReader(buf)}
	id := hotspotData{}
	vmd, _ = id.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{}
		v.vmStructs.StubRoutines.CatchAll = catchAll
		return v, nil
	})
	instance, err := id.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: cr})
	require.NoError(t, err)

	return instance.(*hotspotInstance), vmd, cr, func() {
		for i := initial; i < numStubs; i++ {
			setSlot(i)
		}
	}
}

func stubCount(ii *hotspotInstance) int {
	stubs := ii.stubs.RLock()
	defer ii.stubs.RUnlock(&stubs)
	return len(*stubs)
}

// TestSyncStubMappingsTwoPasses verifies that stubs are scanned once after attach and
// once after the first Java frame, and never again.
func TestSyncStubMappingsTwoPasses(t *testing.T) {
	const numStubs, initial = 20, 10
	ii, vmd, cr, populate := newStubSyncInstance(t, numStubs, initial)

	// Pass 1: stubs generated so far are found.
	ii.syncStubMappings(vmd, nil, 0)
	assert.Equal(t, initial, stubCount(ii))

	// Boot continues and generates the remaining stubs; without a Java frame
	// there is no second pass yet.
	populate()
	cr.reads = 0
	ii.syncStubMappings(vmd, nil, 0)
	assert.Zero(t, cr.reads, "no scan expected before the first Java frame")
	assert.Equal(t, initial, stubCount(ii))

	// Pass 2: runs after the first Java frame and picks up the late stubs.
	ii.markFrameSeen()
	ii.syncStubMappings(vmd, nil, 0)
	assert.Equal(t, numStubs, stubCount(ii))

	// No further scans.
	cr.reads = 0
	ii.syncStubMappings(vmd, nil, 0)
	ii.syncStubMappings(vmd, nil, 0)
	assert.Zero(t, cr.reads, "no scan expected after both passes")
}

// TestSyncStubMappingsFrameAlreadySeen verifies that a single scan is enough when
// the first Java frame was already received before the first scan.
func TestSyncStubMappingsFrameAlreadySeen(t *testing.T) {
	const numStubs = 20
	ii, vmd, cr, _ := newStubSyncInstance(t, numStubs, numStubs)
	ii.markFrameSeen()

	ii.syncStubMappings(vmd, nil, 0)
	assert.Equal(t, numStubs, stubCount(ii))

	cr.reads = 0
	ii.syncStubMappings(vmd, nil, 0)
	assert.Zero(t, cr.reads, "second pass is redundant after a post-boot scan")
}

// hookReaderAt calls hook once, before serving the first read at or above minOff.
type hookReaderAt struct {
	io.ReaderAt
	minOff int64
	hook   func()
}

func (h *hookReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if h.hook != nil && off >= h.minOff {
		hook := h.hook
		h.hook = nil
		hook()
	}
	return h.ReaderAt.ReadAt(p, off)
}

// TestSyncStubMappingsFrameDuringScan verifies that a Java frame arriving while a
// scan is running triggers another scan, which picks up stubs generated meanwhile.
func TestSyncStubMappingsFrameDuringScan(t *testing.T) {
	const numStubs, initial = 20, 10
	ii, vmd, cr, populate := newStubSyncInstance(t, numStubs, initial)
	ii.rm = remotememory.RemoteMemory{ReaderAt: &hookReaderAt{
		ReaderAt: cr,
		// Stub pointers are read below this offset, stub code (boundary sweep) above.
		minOff: 1024,
		hook: func() {
			// Boot finishes and the first frame arrives in the middle of the scan,
			// after the stub pointers were read.
			populate()
			ii.markFrameSeen()
		},
	}}

	ii.syncStubMappings(vmd, nil, 0)
	assert.Equal(t, initial, stubCount(ii), "scan started before the stubs were generated")

	ii.syncStubMappings(vmd, nil, 0)
	assert.Equal(t, numStubs, stubCount(ii))
}

func TestGetMethodPtrCheck(t *testing.T) {
	const (
		methodAddr         = 0x40
		constMethodOffset  = 8
		oldConstMethodAddr = 0x100
		newConstMethodAddr = 0x180
		oldCpoolAddr       = 0x200
		newCpoolAddr       = 0x280
		oldKlassAddr       = 0x300
		newKlassAddr       = 0x340
		oldKlassSym        = 0x400
		newKlassSym        = 0x480
		methodSym          = 0x500
		sigSym             = 0x580
		oldCheck           = uint32(oldConstMethodAddr >> 3)
		newCheck           = uint32(newConstMethodAddr >> 3)
	)

	mem := make([]byte, 2048)
	putSym := func(addr int, s string) {
		binary.LittleEndian.PutUint16(mem[addr:], uint16(len(s)))
		copy(mem[addr+2:], s)
	}
	putMethod := func(cmAddr, cpoolAddr, klassAddr, klassSym int) {
		binary.LittleEndian.PutUint64(mem[methodAddr+constMethodOffset:], uint64(cmAddr))
		binary.LittleEndian.PutUint64(mem[cmAddr:], uint64(cpoolAddr))
		binary.LittleEndian.PutUint16(mem[cmAddr+8:], 1)
		binary.LittleEndian.PutUint16(mem[cmAddr+10:], 2)
		binary.LittleEndian.PutUint64(mem[cpoolAddr:], uint64(klassAddr))
		binary.LittleEndian.PutUint64(mem[cpoolAddr+24+8:], methodSym)
		binary.LittleEndian.PutUint64(mem[cpoolAddr+24+16:], sigSym)
		binary.LittleEndian.PutUint64(mem[klassAddr:], uint64(klassSym))
	}
	putSym(oldKlassSym, "Old")
	putSym(newKlassSym, "New")
	putSym(methodSym, "m")
	putSym(sigSym, "()V")
	putMethod(oldConstMethodAddr, oldCpoolAddr, oldKlassAddr, oldKlassSym)

	id := hotspotData{}
	_, err := id.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{}
		v.vmStructs.Method.ConstMethod = constMethodOffset
		v.vmStructs.ConstMethod.Sizeof = 16
		v.vmStructs.ConstMethod.NameIndex = 8
		v.vmStructs.ConstMethod.SignatureIndex = 10
		v.vmStructs.ConstMethod.CodeSize = 12
		v.vmStructs.ConstMethod.Flags = 14
		v.vmStructs.ConstantPool.Sizeof = 24
		v.vmStructs.ConstantPool.SourceFileNameIndex = 8
		v.vmStructs.InstanceKlass.Sizeof = 16
		v.vmStructs.Symbol.Body = 2
		return v, nil
	})
	require.NoError(t, err)

	cr := &countingReaderAt{r: bytes.NewReader(mem)}
	instance, err := id.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: cr})
	require.NoError(t, err)
	ii := instance.(*hotspotInstance)

	// 1. Cold load populates the cache and resolves Old.m.
	got, err := ii.getMethod(methodAddr, oldCheck, methodCheckValue)
	require.NoError(t, err)
	assert.Equal(t, "void Old.m()", got.methodName.String())

	// 2. Matching ptrCheck hits cache with zero remote reads.
	cr.reads = 0
	hit, err := ii.getMethod(methodAddr, oldCheck, methodCheckValue)
	require.NoError(t, err)
	assert.Same(t, got, hit)
	assert.Zero(t, cr.reads)

	// 3. Method* reuse reloads New.m when live ConstMethod matches the new ptrCheck.
	putMethod(newConstMethodAddr, newCpoolAddr, newKlassAddr, newKlassSym)
	reloaded, err := ii.getMethod(methodAddr, newCheck, methodCheckValue)
	require.NoError(t, err)
	assert.Equal(t, "void New.m()", reloaded.methodName.String())

	// 4. Stale ptrCheck is rejected without evicting the valid live cache entry.
	_, err = ii.getMethod(methodAddr, oldCheck, methodCheckValue)
	require.ErrorIs(t, err, errInterpretedMethodEvicted)
	cr.reads = 0
	stillCached, err := ii.getMethod(methodAddr, newCheck, methodCheckValue)
	require.NoError(t, err)
	assert.Same(t, reloaded, stillCached)
	unchecked, err := ii.getMethod(methodAddr, 0, methodCheckNone)
	require.NoError(t, err)
	assert.Same(t, reloaded, unchecked)
	assert.Zero(t, cr.reads)
}

func TestGetJITInfoRefreshesReusedMethod(t *testing.T) {
	const (
		methodAddr         = 0x40
		constMethodOffset  = 8
		oldConstMethodAddr = 0x100
		newConstMethodAddr = 0x180
		oldCpoolAddr       = 0x200
		newCpoolAddr       = 0x280
		oldKlassAddr       = 0x300
		newKlassAddr       = 0x340
		oldKlassSym        = 0x400
		newKlassSym        = 0x480
		methodSym          = 0x500
		sigSym             = 0x580
		nmethodAddr        = 0x600
		oldCheck           = uint32(oldConstMethodAddr >> 3)
	)

	mem := make([]byte, 2048)
	putSym := func(addr int, s string) {
		binary.LittleEndian.PutUint16(mem[addr:], uint16(len(s)))
		copy(mem[addr+2:], s)
	}
	putMethod := func(cmAddr, cpoolAddr, klassAddr, klassSym int) {
		binary.LittleEndian.PutUint64(mem[methodAddr+constMethodOffset:], uint64(cmAddr))
		binary.LittleEndian.PutUint64(mem[cmAddr:], uint64(cpoolAddr))
		binary.LittleEndian.PutUint16(mem[cmAddr+8:], 1)
		binary.LittleEndian.PutUint16(mem[cmAddr+10:], 2)
		binary.LittleEndian.PutUint64(mem[cpoolAddr:], uint64(klassAddr))
		binary.LittleEndian.PutUint64(mem[cpoolAddr+24+8:], methodSym)
		binary.LittleEndian.PutUint64(mem[cpoolAddr+24+16:], sigSym)
		binary.LittleEndian.PutUint64(mem[klassAddr:], uint64(klassSym))
	}
	putNmethod := func(compileID uint32) {
		binary.LittleEndian.PutUint32(mem[nmethodAddr:], compileID)
		binary.LittleEndian.PutUint64(mem[nmethodAddr+8:], methodAddr)
		binary.LittleEndian.PutUint32(mem[nmethodAddr+16:], 32)
		binary.LittleEndian.PutUint32(mem[nmethodAddr+20:], 32)
		binary.LittleEndian.PutUint32(mem[nmethodAddr+24:], 32)
		binary.LittleEndian.PutUint32(mem[nmethodAddr+28:], 32)
	}
	putSym(oldKlassSym, "Old")
	putSym(newKlassSym, "New")
	putSym(methodSym, "m")
	putSym(sigSym, "()V")
	putMethod(oldConstMethodAddr, oldCpoolAddr, oldKlassAddr, oldKlassSym)

	id := hotspotData{}
	_, err := id.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{}
		v.version = 0x11000000 // JDK 17 (< 23)
		v.nmethodUsesOffsets = 1
		v.vmStructs.Method.ConstMethod = constMethodOffset
		v.vmStructs.ConstMethod.Sizeof = 16
		v.vmStructs.ConstMethod.NameIndex = 8
		v.vmStructs.ConstMethod.SignatureIndex = 10
		v.vmStructs.ConstMethod.CodeSize = 12
		v.vmStructs.ConstMethod.Flags = 14
		v.vmStructs.ConstantPool.Sizeof = 24
		v.vmStructs.ConstantPool.SourceFileNameIndex = 8
		v.vmStructs.InstanceKlass.Sizeof = 16
		v.vmStructs.Symbol.Body = 2
		v.vmStructs.Nmethod.Sizeof = 32
		v.vmStructs.Nmethod.CompileID = 0
		v.vmStructs.Nmethod.Method = 8
		v.vmStructs.Nmethod.MetadataOffset = 16
		v.vmStructs.Nmethod.ScopesDataOffset = 20
		v.vmStructs.Nmethod.ScopesPcsOffset = 24
		v.vmStructs.Nmethod.DependenciesOffset = 28
		return v, nil
	})
	require.NoError(t, err)

	cr := &countingReaderAt{r: bytes.NewReader(mem)}
	instance, err := id.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: cr})
	require.NoError(t, err)
	ii := instance.(*hotspotInstance)

	// Load Old.m into addrToMethod[methodAddr].
	oldMethod, err := ii.getMethod(methodAddr, oldCheck, methodCheckValue)
	require.NoError(t, err)
	assert.Equal(t, "void Old.m()", oldMethod.methodName.String())

	// 1. Overwrite Method* with New.m and load an nmethod referencing methodAddr.
	// Track reads of Method._constMethod to ensure it is read only once.
	putMethod(newConstMethodAddr, newCpoolAddr, newKlassAddr, newKlassSym)
	putNmethod(1)
	constMethodPtrOff := int64(methodAddr + constMethodOffset)
	var constMethodPtrReads int
	ii.rm = remotememory.RemoteMemory{ReaderAt: &offsetCountingReaderAt{
		ReaderAt: cr,
		target:   constMethodPtrOff,
		count:    &constMethodPtrReads,
	}}

	jit, err := ii.getJITInfo(nmethodAddr, 1)
	require.NoError(t, err)
	assert.Equal(t, "void New.m()", jit.method.methodName.String())
	assert.Equal(t, 1, constMethodPtrReads, "Method._constMethod should be read exactly once")
	cached, ok := ii.addrToMethod.Get(methodAddr)
	require.True(t, ok)
	assert.Same(t, jit.method, cached)
	assert.Equal(t, "void New.m()", cached.methodName.String())

	// 2. Subsequent getJITInfo with same compileID hits cache with zero remote reads.
	cr.reads = 0
	jitHit, err := ii.getJITInfo(nmethodAddr, 1)
	require.NoError(t, err)
	assert.Same(t, jit, jitHit)
	assert.Zero(t, cr.reads)

	// 3. Recompile (compileID = 2, same New.m) validates live Method._constMethod and
	// returns the same cached *hotspotMethod without reloading ConstMethod/cpool/klass.
	putNmethod(2)
	cr.reads = 0
	jitRecompiled, err := ii.getJITInfo(nmethodAddr, 2)
	require.NoError(t, err)
	assert.Same(t, cached, jitRecompiled.method)
	// Reads: 1 for nmethod, 1 for Method._constMethod, 1 for nmethod metadata/scopes (0 bytes).
	assert.Equal(t, 3, cr.reads)

	// 4. Zeroed Method._constMethod under methodCheckLive does not return stale cache.
	binary.LittleEndian.PutUint64(mem[methodAddr+constMethodOffset:], 0)
	_, err = ii.getMethod(methodAddr, 0, methodCheckLive)
	require.Error(t, err)
}

type offsetCountingReaderAt struct {
	io.ReaderAt
	target int64
	count  *int
}

func (o *offsetCountingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == o.target {
		*o.count++
	}
	return o.ReaderAt.ReadAt(p, off)
}
