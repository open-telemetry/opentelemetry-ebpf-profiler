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
	"go.opentelemetry.io/ebpf-profiler/support"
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

// TestGetMethodPtrCheck verifies interpreted Method* caching, reload on ConstMethod*
// reuse, and non-evicting rejection of stale ptrCheck values.
func TestGetMethodPtrCheck(t *testing.T) {
	const (
		methodAddr         = libpf.Address(0x40)
		oldConstMethodAddr = libpf.Address(0x100)
		newConstMethodAddr = libpf.Address(0x180)
		oldCpoolAddr       = 0x200
		newCpoolAddr       = 0x280
		oldKlassAddr       = 0x300
		newKlassAddr       = 0x340
		oldKlassSym        = 0x400
		newKlassSym        = 0x480
		oldCheck           = uint32(oldConstMethodAddr >> 3)
		newCheck           = uint32(newConstMethodAddr >> 3)
	)

	f := newHotspotMethodFixture(t)
	f.putSym(oldKlassSym, "Old")
	f.putSym(newKlassSym, "New")
	f.putMethod(methodAddr, oldConstMethodAddr, oldCpoolAddr, oldKlassAddr, oldKlassSym)

	// 1. Cold load populates the cache and resolves Old.m.
	got, err := f.ii.getMethod(methodAddr, oldCheck)
	require.NoError(t, err)
	assert.Equal(t, "void Old.m()", got.methodName.String())

	// 2. Matching ptrCheck hits cache with zero remote reads.
	f.resetReads()
	hit, err := f.ii.getMethod(methodAddr, oldCheck)
	require.NoError(t, err)
	assert.Same(t, got, hit)
	assert.Zero(t, f.mem.reads)

	// 3. Method* reuse reloads New.m when live ConstMethod matches the new ptrCheck.
	f.putMethod(methodAddr, newConstMethodAddr, newCpoolAddr, newKlassAddr, newKlassSym)
	reloaded, err := f.ii.getMethod(methodAddr, newCheck)
	require.NoError(t, err)
	assert.Equal(t, "void New.m()", reloaded.methodName.String())

	// 4. Stale ptrCheck is rejected in 1 read without evicting the valid live cache entry.
	f.resetReads()
	stale, err := f.ii.getMethod(methodAddr, oldCheck)
	require.ErrorIs(t, err, errInterpretedMethodEvicted)
	assert.Nil(t, stale)
	assert.Equal(t, 1, f.mem.reads)
	f.resetReads()
	stillCached, err := f.ii.getMethod(methodAddr, newCheck)
	require.NoError(t, err)
	assert.Same(t, reloaded, stillCached)
	assert.Zero(t, f.mem.reads)
}

// TestGetJITInfoRefreshesReusedMethod verifies that getJITInfo validates Method._constMethod
// once per miss, refreshes reused Method* entries, reuses matching entries across recompiles,
// and rejects zeroed ConstMethod* pointers with errNullConstMethod.
func TestGetJITInfoRefreshesReusedMethod(t *testing.T) {
	const (
		methodAddr         = libpf.Address(0x40)
		oldConstMethodAddr = libpf.Address(0x100)
		newConstMethodAddr = libpf.Address(0x180)
		oldCpoolAddr       = 0x200
		newCpoolAddr       = 0x280
		oldKlassAddr       = 0x300
		newKlassAddr       = 0x340
		oldKlassSym        = 0x400
		newKlassSym        = 0x480
		oldCheck           = uint32(oldConstMethodAddr >> 3)
	)

	f := newHotspotMethodFixture(t)
	f.putSym(oldKlassSym, "Old")
	f.putSym(newKlassSym, "New")
	f.putMethod(methodAddr, oldConstMethodAddr, oldCpoolAddr, oldKlassAddr, oldKlassSym)

	// Load Old.m into addrToMethod[methodAddr].
	oldMethod, err := f.ii.getMethod(methodAddr, oldCheck)
	require.NoError(t, err)
	assert.Equal(t, "void Old.m()", oldMethod.methodName.String())

	// 1. Overwrite Method* with New.m and load an nmethod referencing methodAddr.
	// Track reads of Method._constMethod to ensure it is read only once.
	f.putMethod(methodAddr, newConstMethodAddr, newCpoolAddr, newKlassAddr, newKlassSym)
	f.putNmethod(testNmethodAddr, 1, methodAddr, nil, nil, nil)
	f.mem.target = int64(methodAddr + testConstMethodOffset)
	f.resetReads()

	jit, err := f.ii.getJITInfo(testNmethodAddr, 1)
	require.NoError(t, err)
	assert.Equal(t, "void New.m()", jit.method.methodName.String())
	assert.Equal(t, 1, f.mem.targetReads, "Method._constMethod should be read exactly once")
	cached, ok := f.ii.addrToMethod.Get(methodAddr)
	require.True(t, ok)
	assert.Same(t, jit.method, cached)
	assert.Equal(t, "void New.m()", cached.methodName.String())

	// 2. Subsequent getJITInfo with same compileID hits cache with zero remote reads.
	f.resetReads()
	jitHit, err := f.ii.getJITInfo(testNmethodAddr, 1)
	require.NoError(t, err)
	assert.Same(t, jit, jitHit)
	assert.Zero(t, f.mem.reads)

	// 3. Recompile (compileID = 2, same New.m) validates live Method._constMethod and
	// returns the same cached *hotspotMethod without reloading ConstMethod/cpool/klass.
	f.putNmethod(testNmethodAddr, 2, methodAddr, nil, nil, nil)
	f.resetReads()
	jitRecompiled, err := f.ii.getJITInfo(testNmethodAddr, 2)
	require.NoError(t, err)
	assert.Same(t, cached, jitRecompiled.method)
	// Reads: 1 for nmethod, 1 for Method._constMethod, 1 for nmethod metadata/scopes (0 bytes).
	assert.Equal(t, 3, f.mem.reads)

	// 4. Zeroed Method._constMethod under getMethodLive returns errNullConstMethod.
	binary.LittleEndian.PutUint64(f.mem.base[int(methodAddr)+testConstMethodOffset:], 0)
	_, err = f.ii.getMethodLive(methodAddr)
	require.ErrorIs(t, err, errNullConstMethod)
}

type sparseMemReaderAt struct {
	base        []byte
	regions     map[int64][]byte
	reads       int
	target      int64
	targetReads int
}

func (s *sparseMemReaderAt) ReadAt(p []byte, off int64) (int, error) {
	s.reads++
	if s.target != 0 && off <= s.target && s.target < off+int64(len(p)) {
		s.targetReads++
	}
	if off < 0x40 {
		return 0, fmt.Errorf("unmapped address %#x", off)
	}
	if off < int64(len(s.base)) {
		n := copy(p, s.base[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	for base, buf := range s.regions {
		if off >= base && off < base+int64(len(buf)) {
			n := copy(p, buf[off-base:])
			if n < len(p) {
				return n, io.EOF
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("unmapped address %#x", off)
}

type hotspotMethodFixture struct {
	mem *sparseMemReaderAt
	ii  *hotspotInstance
}

const (
	testConstMethodOffset = 8
	testMethodSym         = 0x500
	testSigSym            = 0x580
	testNmethodAddr       = 0x600
)

func newHotspotMethodFixture(t *testing.T) *hotspotMethodFixture {
	t.Helper()
	mem := &sparseMemReaderAt{
		base:    make([]byte, 4096),
		regions: make(map[int64][]byte),
	}
	id := hotspotData{}
	_, err := id.GetOrInit(func() (hotspotVMData, error) {
		v := hotspotVMData{}
		v.version = 0x11000000 // JDK 17 (< 23)
		v.nmethodUsesOffsets = 1
		v.vmStructs.Method.ConstMethod = testConstMethodOffset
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
		v.vmStructs.PcDesc.Sizeof = 8
		v.vmStructs.PcDesc.PcOffset = 0
		v.vmStructs.PcDesc.ScopeDecodeOffset = 4
		return v, nil
	})
	require.NoError(t, err)

	instance, err := id.Attach(nil, 0, 0, remotememory.RemoteMemory{ReaderAt: mem})
	require.NoError(t, err)
	f := &hotspotMethodFixture{
		mem: mem,
		ii:  instance.(*hotspotInstance),
	}
	f.putSym(testMethodSym, "m")
	f.putSym(testSigSym, "()V")
	return f
}

func (f *hotspotMethodFixture) putSym(addr int, s string) {
	binary.LittleEndian.PutUint16(f.mem.base[addr:], uint16(len(s)))
	copy(f.mem.base[addr+2:], s)
}

func (f *hotspotMethodFixture) putMethod(
	methodAddr, cmAddr libpf.Address, cpoolAddr, klassAddr, klassSym int,
) {
	binary.LittleEndian.PutUint64(f.mem.base[int(methodAddr)+testConstMethodOffset:], uint64(cmAddr))
	cm := make([]byte, 16)
	binary.LittleEndian.PutUint64(cm[0:], uint64(cpoolAddr))
	binary.LittleEndian.PutUint16(cm[8:], 1)
	binary.LittleEndian.PutUint16(cm[10:], 2)
	if cmAddr < libpf.Address(len(f.mem.base)) {
		copy(f.mem.base[int(cmAddr):], cm)
	} else {
		f.mem.regions[int64(cmAddr)] = cm
	}
	binary.LittleEndian.PutUint64(f.mem.base[cpoolAddr:], uint64(klassAddr))
	binary.LittleEndian.PutUint64(f.mem.base[cpoolAddr+24+8:], testMethodSym)
	binary.LittleEndian.PutUint64(f.mem.base[cpoolAddr+24+16:], testSigSym)
	binary.LittleEndian.PutUint64(f.mem.base[klassAddr:], uint64(klassSym))
}

func (f *hotspotMethodFixture) putNmethod(
	nmethodAddr int, compileID uint32, methodAddr libpf.Address,
	metadata, scopesData, scopesPcs []byte,
) {
	const headerSize = 32
	metaOff := headerSize
	scopesDataOff := metaOff + len(metadata)
	scopesPcsOff := scopesDataOff + len(scopesData)
	depsOff := scopesPcsOff + len(scopesPcs)

	binary.LittleEndian.PutUint32(f.mem.base[nmethodAddr:], compileID)
	binary.LittleEndian.PutUint64(f.mem.base[nmethodAddr+8:], uint64(methodAddr))
	binary.LittleEndian.PutUint32(f.mem.base[nmethodAddr+16:], uint32(metaOff))
	binary.LittleEndian.PutUint32(f.mem.base[nmethodAddr+20:], uint32(scopesDataOff))
	binary.LittleEndian.PutUint32(f.mem.base[nmethodAddr+24:], uint32(scopesPcsOff))
	binary.LittleEndian.PutUint32(f.mem.base[nmethodAddr+28:], uint32(depsOff))

	copy(f.mem.base[nmethodAddr+metaOff:], metadata)
	copy(f.mem.base[nmethodAddr+scopesDataOff:], scopesData)
	copy(f.mem.base[nmethodAddr+scopesPcsOff:], scopesPcs)
}

func (f *hotspotMethodFixture) resetReads() {
	f.mem.reads = 0
	f.mem.targetReads = 0
}

func makeHotspotFrame(
	addr libpf.Address, subtype uint8, ripOrBci, ptrCheck uint32,
) libpf.EbpfFrame {
	ef := libpf.NewEbpfFrame(libpf.HotSpotFrame, 0, 3, 0)
	ef[1] = uint64(addr)
	ef[2] = (uint64(subtype) << 60) | (uint64(ripOrBci) << 32) | uint64(ptrCheck)
	return ef
}

func hotspotFrameNames(frames libpf.Frames) []string {
	names := make([]string, 0, len(frames))
	for _, fr := range frames {
		names = append(names, fr.Value().FunctionName.String())
	}
	return names
}

// TestSymbolizeInterpretedNullConstMethod verifies that a zeroed Method._constMethod
// paired with ptrCheck == 0 fails closed without reading address 0 or poisoning the cache.
func TestSymbolizeInterpretedNullConstMethod(t *testing.T) {
	const methodAddr = libpf.Address(0x40)
	f := newHotspotMethodFixture(t)
	binary.LittleEndian.PutUint64(f.mem.base[int(methodAddr)+testConstMethodOffset:], 0)

	var frames libpf.Frames
	f.resetReads()
	err := f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, 0),
		&frames,
		libpf.FrameMapping{},
	)
	require.ErrorIs(t, err, errNullConstMethod)
	assert.Empty(t, frames)
	assert.Equal(t, uint64(1), f.ii.failCount.Load())
	assert.Equal(t, 1, f.mem.reads)
	_, ok := f.ii.addrToMethod.Get(methodAddr)
	assert.False(t, ok)
}

// TestGetJITInfoFull64BitConstMethodValidation verifies that live validation compares the
// full 64-bit ConstMethod pointer (not a truncated uint32(ptr>>3)) and handles legitimate
// 32 GiB-aligned ConstMethod pointers (ptrCheck == 0) without aliasing low-3-bit values.
func TestGetJITInfoFull64BitConstMethodValidation(t *testing.T) {
	const (
		methodAddr   = libpf.Address(0x40)
		oldCM        = libpf.Address(0x100)
		strideCM     = libpf.Address((1 << 35) + 0x100) // same uint32(cm>>3) as oldCM
		alignedCM    = libpf.Address(1 << 35)           // valid ConstMethod* with ptrCheck == 0
		oldCpool     = 0x200
		newCpool     = 0x280
		alignedCpool = 0x300
		oldKlass     = 0x380
		newKlass     = 0x3c0
		alignedKlass = 0x3e0
		oldSym       = 0x400
		newSym       = 0x440
		alignedSym   = 0x480
	)
	f := newHotspotMethodFixture(t)
	f.putSym(oldSym, "Old")
	f.putSym(newSym, "New")
	f.putSym(alignedSym, "Aligned")

	// Sub-case A: 32 GiB stride aliasing on Method* reuse.
	f.putMethod(methodAddr, oldCM, oldCpool, oldKlass, oldSym)
	var frames libpf.Frames
	err := f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, uint32(oldCM>>3)),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void Old.m()"}, hotspotFrameNames(frames))

	f.putMethod(methodAddr, strideCM, newCpool, newKlass, newSym)
	f.putNmethod(testNmethodAddr, 1, methodAddr, nil, nil, nil)
	jit, err := f.ii.getJITInfo(testNmethodAddr, 1)
	require.NoError(t, err)
	assert.Equal(t, "void New.m()", jit.method.methodName.String())

	// Sub-case B: legitimate 32 GiB-aligned ConstMethod* (ptrCheck == 0).
	f.putMethod(methodAddr, alignedCM, alignedCpool, alignedKlass, alignedSym)
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, 0),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void Aligned.m()"}, hotspotFrameNames(frames))

	f.resetReads()
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, 0),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void Aligned.m()"}, hotspotFrameNames(frames))
	assert.Zero(t, f.mem.reads)

	// Corrupt low 3 bits (uint32(0x3>>3) == 0 == uint32(alignedCM>>3)).
	binary.LittleEndian.PutUint64(f.mem.base[int(methodAddr)+testConstMethodOffset:], 0x3)
	f.putNmethod(testNmethodAddr, 2, methodAddr, nil, nil, nil)
	_, err = f.ii.getJITInfo(testNmethodAddr, 2)
	require.Error(t, err)

	// Zeroed ConstMethod* under live check must fail closed.
	binary.LittleEndian.PutUint64(f.mem.base[int(methodAddr)+testConstMethodOffset:], 0)
	f.putNmethod(testNmethodAddr, 3, methodAddr, nil, nil, nil)
	_, err = f.ii.getJITInfo(testNmethodAddr, 3)
	require.ErrorIs(t, err, errNullConstMethod)
}

// TestSymbolizeJITInlinedMethodReuse verifies that JIT inlined scopes validate reused
// Method* pointers via live check and cache resolved methods on hotspotJITInfo so later
// samples remain isolated from subsequent addrToMethod overwrites.
func TestSymbolizeJITInlinedMethodReuse(t *testing.T) {
	const (
		callerMethodAddr  = libpf.Address(0x40)
		inlinedMethodAddr = libpf.Address(0x60)

		callerCM      = libpf.Address(0x100)
		oldCalleeCM   = libpf.Address(0x140)
		newCalleeCM   = libpf.Address(0x180)
		otherCallerCM = libpf.Address(0x1c0)
		otherCalleeCM = libpf.Address(0x200)

		callerCpool      = 0x240
		oldCalleeCpool   = 0x280
		newCalleeCpool   = 0x2c0
		otherCallerCpool = 0x300
		otherCalleeCpool = 0x340

		callerKlass      = 0x380
		oldCalleeKlass   = 0x390
		newCalleeKlass   = 0x3a0
		otherCallerKlass = 0x3b0
		otherCalleeKlass = 0x3c0

		callerSym      = 0x400
		oldCalleeSym   = 0x420
		newCalleeSym   = 0x440
		otherCallerSym = 0x460
		otherCalleeSym = 0x480
	)
	f := newHotspotMethodFixture(t)
	f.putSym(callerSym, "Caller")
	f.putSym(oldCalleeSym, "OldCallee")
	f.putSym(newCalleeSym, "NewCallee")
	f.putSym(otherCallerSym, "OtherCaller")
	f.putSym(otherCalleeSym, "OtherCallee")

	// Pre-cache OldCallee in addrToMethod[inlinedMethodAddr].
	f.putMethod(callerMethodAddr, callerCM, callerCpool, callerKlass, callerSym)
	f.putMethod(inlinedMethodAddr, oldCalleeCM, oldCalleeCpool, oldCalleeKlass, oldCalleeSym)
	var frames libpf.Frames
	err := f.ii.Symbolize(
		makeHotspotFrame(inlinedMethodAddr, support.FrameHotspotInterpreter, 0, uint32(oldCalleeCM>>3)),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void OldCallee.m()"}, hotspotFrameNames(frames))

	// Reuse inlinedMethodAddr for NewCallee and compile an nmethod that inlines it.
	f.putMethod(inlinedMethodAddr, newCalleeCM, newCalleeCpool, newCalleeKlass, newCalleeSym)
	metadata := make([]byte, 16)
	binary.LittleEndian.PutUint64(metadata[0:], uint64(callerMethodAddr))
	binary.LittleEndian.PutUint64(metadata[8:], uint64(inlinedMethodAddr))
	// Offset 1: outer (next=0, methodIdx=1, bci=1); offset 4: inner (next=1, methodIdx=2, bci=1).
	scopesData := []byte{0, 0, 1, 1, 1, 2, 1}
	scopesPcs := make([]byte, 16)
	binary.LittleEndian.PutUint32(scopesPcs[0:], 0)
	binary.LittleEndian.PutUint32(scopesPcs[4:], 4)
	binary.LittleEndian.PutUint32(scopesPcs[8:], 4)
	binary.LittleEndian.PutUint32(scopesPcs[12:], 4)
	f.putNmethod(testNmethodAddr, 1, callerMethodAddr, metadata, scopesData, scopesPcs)

	// First JIT sample must resolve NewCallee (not stale OldCallee) and Caller.
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 0, 1),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void NewCallee.m()", "void Caller.m()"}, hotspotFrameNames(frames))

	// Subsequent sample at another pcDelta hits hotspotJITInfo's cached methods with 0 reads.
	f.resetReads()
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 4, 1),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void NewCallee.m()", "void Caller.m()"}, hotspotFrameNames(frames))
	assert.Zero(t, f.mem.reads)

	// Reuse BOTH Method* addresses and refresh them in addrToMethod. A delayed sample for the
	// cached nmethod (compileID=1) must remain isolated from the new generation.
	f.putMethod(callerMethodAddr, otherCallerCM, otherCallerCpool, otherCallerKlass, otherCallerSym)
	f.putMethod(inlinedMethodAddr, otherCalleeCM, otherCalleeCpool, otherCalleeKlass, otherCalleeSym)
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(callerMethodAddr, support.FrameHotspotInterpreter, 0, uint32(otherCallerCM>>3)),
		&frames,
		libpf.FrameMapping{},
	))
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(inlinedMethodAddr, support.FrameHotspotInterpreter, 0, uint32(otherCalleeCM>>3)),
		&frames,
		libpf.FrameMapping{},
	))

	f.resetReads()
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 4, 1),
		&frames,
		libpf.FrameMapping{},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"void NewCallee.m()", "void Caller.m()"}, hotspotFrameNames(frames))
	assert.Zero(t, f.mem.reads)
}

// TestSymbolizeEvictionAndErrorHandling verifies Symbolize wiring for cold/warm interpreted
// evictions, stale JIT compileIDs, and unreadable Method* pointers.
func TestSymbolizeEvictionAndErrorHandling(t *testing.T) {
	const (
		methodAddr   = libpf.Address(0x40)
		unmappedAddr = libpf.Address(0xdead000)
		cmAddr       = libpf.Address(0x100)
		cpoolAddr    = 0x200
		klassAddr    = 0x300
		klassSym     = 0x400
		liveCheck    = uint32(cmAddr >> 3)
		staleCheck   = liveCheck + 1
	)
	f := newHotspotMethodFixture(t)
	f.putSym(klassSym, "Live")
	f.putMethod(methodAddr, cmAddr, cpoolAddr, klassAddr, klassSym)

	// Cold stale interpreted ptrCheck: fails in 1 read without populating addrToMethod.
	var frames libpf.Frames
	f.resetReads()
	err := f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, staleCheck),
		&frames,
		libpf.FrameMapping{},
	)
	require.ErrorIs(t, err, errInterpretedMethodEvicted)
	assert.Empty(t, frames)
	assert.Equal(t, 1, f.mem.reads)
	assert.Equal(t, uint64(1), f.ii.failCount.Load())
	_, ok := f.ii.addrToMethod.Get(methodAddr)
	assert.False(t, ok)

	// Warm entry survives stale ptrCheck rejection (1 read, no eviction).
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, liveCheck),
		&frames,
		libpf.FrameMapping{},
	))
	assert.Equal(t, []string{"void Live.m()"}, hotspotFrameNames(frames))

	frames = frames[:0]
	f.resetReads()
	err = f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, staleCheck),
		&frames,
		libpf.FrameMapping{},
	)
	require.ErrorIs(t, err, errInterpretedMethodEvicted)
	assert.Empty(t, frames)
	assert.Equal(t, 1, f.mem.reads)
	f.resetReads()
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(methodAddr, support.FrameHotspotInterpreter, 0, liveCheck),
		&frames,
		libpf.FrameMapping{},
	))
	assert.Equal(t, []string{"void Live.m()"}, hotspotFrameNames(frames))
	assert.Zero(t, f.mem.reads)

	// Cold stale JIT compileID returns errJITInfoEvicted.
	f.putNmethod(testNmethodAddr, 10, methodAddr, nil, nil, nil)
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 0, 9),
		&frames,
		libpf.FrameMapping{},
	)
	require.ErrorIs(t, err, errJITInfoEvicted)
	assert.Empty(t, frames)

	// Warm JIT entry survives stale compileID rejection.
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 0, 10),
		&frames,
		libpf.FrameMapping{},
	))
	assert.Equal(t, []string{"void Live.m()"}, hotspotFrameNames(frames))

	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 0, 9),
		&frames,
		libpf.FrameMapping{},
	)
	require.ErrorIs(t, err, errJITInfoEvicted)
	assert.Empty(t, frames)

	f.resetReads()
	frames = frames[:0]
	require.NoError(t, f.ii.Symbolize(
		makeHotspotFrame(testNmethodAddr, support.FrameHotspotNative, 0, 10),
		&frames,
		libpf.FrameMapping{},
	))
	assert.Equal(t, []string{"void Live.m()"}, hotspotFrameNames(frames))
	assert.Zero(t, f.mem.reads)

	// Unreadable Method* returns wrapped read error, not errInterpretedMethodEvicted.
	frames = frames[:0]
	err = f.ii.Symbolize(
		makeHotspotFrame(unmappedAddr, support.FrameHotspotInterpreter, 0, liveCheck),
		&frames,
		libpf.FrameMapping{},
	)
	require.Error(t, err)
	require.NotErrorIs(t, err, errInterpretedMethodEvicted)

	f.putNmethod(testNmethodAddr, 11, unmappedAddr, nil, nil, nil)
	_, err = f.ii.getJITInfo(testNmethodAddr, 11)
	require.Error(t, err)
	require.NotErrorIs(t, err, errInterpretedMethodEvicted)
}
