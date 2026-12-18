// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package luajit

import (
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// fakeMem is a sparse remote memory made of independent segments.
type fakeMem map[uint64][]byte

func (m fakeMem) ReadAt(p []byte, off int64) (int, error) {
	for base, b := range m {
		if uint64(off) >= base && uint64(off)+uint64(len(p)) <= base+uint64(len(b)) {
			return copy(p, b[uint64(off)-base:]), nil
		}
	}
	return 0, io.EOF
}

const (
	testPT        = 0x30000
	testChunkname = 0x40000
	testKStr      = 0x41000
)

// newFakeProto lays out a GCproto for `f()` the way lj_parse.c fs_finish
// does: header, 3 bytecodes, 1 GC constant, k, 2 lineinfo bytes, no upvalue
// names and an empty varinfo.
//
//	104: FUNCF, GGET 0 "f", CALL 0
//	120: kgc[0] = "f"
//	128: k, lineinfo
//	130: uvinfo, varinfo
//	131: end
func newFakeProto() fakeMem {
	pt := make([]byte, 131)
	le := binary.LittleEndian
	le.PutUint32(pt[12:], 3)               // sizebc
	le.PutUint64(pt[32:], testPT+128)      // k
	le.PutUint32(pt[48:], 1)               // sizekgc
	le.PutUint32(pt[56:], uint32(len(pt))) // sizept
	le.PutUint64(pt[64:], testChunkname)   // chunkname
	le.PutUint32(pt[72:], 10)              // firstline
	le.PutUint32(pt[76:], 2)               // numline
	le.PutUint64(pt[80:], testPT+128)      // lineinfo
	le.PutUint64(pt[88:], testPT+130)      // uvinfo
	le.PutUint64(pt[96:], testPT+130)      // varinfo
	le.PutUint32(pt[104:], insAD(BC_FUNCF, 1, 0))
	le.PutUint32(pt[108:], insAD(BC_GGET, 0, 0))
	le.PutUint32(pt[112:], ins(BC_CALL, 0, 1, 1))
	le.PutUint64(pt[120:], testKStr)
	pt[128], pt[129] = 1, 2

	str := func(s string) []byte {
		// RemoteMemory.String reads in chunks, so leave room after the string.
		b := make([]byte, 4096)
		b[9] = stringGCType
		copy(b[sizeofGCstr:], s)
		return b
	}
	return fakeMem{testPT: pt, testChunkname: str("@t.lua"), testKStr: str("f")}
}

func TestNewProtoFake(t *testing.T) {
	rm := remotememory.RemoteMemory{ReaderAt: newFakeProto()}
	p, err := newProto(rm, testPT)
	require.NoError(t, err)
	require.Equal(t, "@t.lua", p.name)
	require.Equal(t, []string{"f"}, p.constants)
	require.Equal(t, uint32(12), p.getLine(2))
	name, err := p.getFunctionName(2)
	require.NoError(t, err)
	require.Equal(t, "f", name)
}

func TestNewProtoBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		off    int
		val    uint32
		errMsg string
	}{
		{"sizept too large", 56, maxProtoSize + 1, "invalid GCproto size"},
		{"sizept too small", 56, sizeofGCproto - 1, "invalid GCproto size"},
		{"sizebc past end", 12, 1000, "invalid bytecode size"},
		{"sizebc into lineinfo", 12, 7, "invalid bytecode size"},
		{"sizekgc into bytecode", 48, 2, "invalid GCproto constant count"},
		{"sizekgc huge", 48, 1 << 31, "invalid GCproto constant count"},
		{"lineinfo too wide", 76, 300, "invalid GCproto lineinfo size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newFakeProto()
			binary.LittleEndian.PutUint32(m[testPT][tc.off:], tc.val)
			_, err := newProto(remotememory.RemoteMemory{ReaderAt: m}, testPT)
			require.ErrorContains(t, err, tc.errMsg)
		})
	}
}

func TestGetGCprotoCache(t *testing.T) {
	m := newFakeProto()
	inst, err := (&luajitData{}).Attach(nil, 1, 0, remotememory.RemoteMemory{ReaderAt: m})
	require.NoError(t, err)
	l := inst.(*luajitInstance)

	p1, err := l.getGCproto(testPT)
	require.NoError(t, err)
	require.Equal(t, uint32(10), p1.firstline)

	p2, err := l.getGCproto(testPT)
	require.NoError(t, err)
	require.Same(t, p1, p2)

	p, err := l.getGCproto(0)
	require.NoError(t, err)
	require.Nil(t, p)
}

func TestGetSlotNameBitOp(t *testing.T) {
	// GGET 0 "f"; BAND 0 = 0 & 0 (numbered where FUNCV is); CALL 0.
	// The bitwise op overwrites the slot, so the call is not named "f".
	p := &proto{
		protoRaw: protoRaw{sizebc: 4},
		bc: []uint32{
			insAD(BC_FUNCF, 1, 0),
			insAD(BC_GGET, 0, 0),
			ins(BC_FUNCF+3, 0, 0, 0),
			ins(BC_CALL, 0, 1, 1),
		},
		constants: []string{"f"},
	}
	name, err := p.getFunctionName(3)
	require.NoError(t, err)
	require.Empty(t, name)

	require.False(t, bcIsBitOp(BC_FUNCF-1))
	require.True(t, bcIsBitOp(BC_FUNCF))
	require.True(t, bcIsBitOp(BC_FUNCF+bcNumBitOps-1))
	require.False(t, bcIsBitOp(BC_FUNCF+bcNumBitOps))
}
