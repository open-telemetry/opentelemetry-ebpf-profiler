// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package luajit

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseVarinfo(t *testing.T) {
	// Lifted from bcline function in bc.lua:
	// https://github.com/openresty/luajit2/blob/098183d/src/jit/bc.lua#L65
	b := []byte{0x66, 0x75, 0x6e, 0x63, 0x0, 0x0, 0xdc, 0x1, 0x70, 0x63, 0x0, 0x0, 0xdc, 0x1, 0x70,
		0x72, 0x65, 0x66, 0x69, 0x78, 0x0, 0x0, 0xdc, 0x1, 0x6c, 0x69, 0x6e, 0x65, 0x69, 0x6e,
		0x66, 0x6f, 0x0, 0x0, 0xdc, 0x1, 0x69, 0x6e, 0x73, 0x0, 0xa, 0xd2, 0x1, 0x6d, 0x0, 0x0,
		0xd2, 0x1, 0x6c, 0x0, 0x0, 0xd2, 0x1, 0x6d, 0x61, 0x0, 0xf, 0xc3, 0x1, 0x6d, 0x62, 0x0,
		0x0, 0xc3, 0x1, 0x6d, 0x63, 0x0, 0x0, 0xc3, 0x1, 0x61, 0x0, 0x7, 0xbc, 0x1, 0x6f, 0x69,
		0x64, 0x78, 0x0, 0x5, 0xb7, 0x1, 0x6f, 0x70, 0x0, 0x5, 0xb2, 0x1, 0x73, 0x0, 0x1, 0xb1,
		0x1, 0x64, 0x0, 0x27, 0x8a, 0x1, 0x6b, 0x63, 0x0, 0x17, 0x73, 0x66, 0x69, 0x0, 0x2c, 0x9,
		0x6b, 0x61, 0x0, 0x17, 0x8, 0x62, 0x0, 0xe, 0xf, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x79,
		0xf5, 0x0}
	for _, tc := range []struct {
		name          string
		startpc, endp uint32
		slot          uint32
	}{
		{"func", 0, 220, 0},
		{"pc", 0, 220, 1},
		{"prefix", 0, 220, 2},
		{"lineinfo", 0, 220, 3},
		{"ins", 10, 220, 4},
		{"m", 10, 220, 5},
		{"l", 10, 220, 6},
		{"ma", 25, 220, 7},
		{"mb", 25, 220, 8},
		{"mc", 25, 220, 9},
		{"a", 32, 220, 10},
		{"oidx", 37, 220, 11},
		{"op", 42, 220, 12},
		{"s", 43, 220, 13},
		{"d", 82, 220, 14},
		{"kc", 105, 220, 15},
		{"fi", 149, 158, 16},
		{"ka", 172, 180, 16},
		{"b", 186, 201, 16},
	} {
		s, err := parseVarinfo(b, tc.startpc, tc.slot)
		require.NoError(t, err)
		require.Equal(t, s, tc.name)
	}
}

func TestParseULEB128(t *testing.T) {
	for _, tc := range []struct {
		name  string
		in    []byte
		want  uint32
		rest  []byte
		error bool
	}{
		{name: "1 byte", in: []byte{0x05}, want: 5, rest: []byte{}},
		{name: "2 bytes", in: []byte{0xc8, 0x01}, want: 200, rest: []byte{}},
		{name: "3 bytes", in: []byte{0x80, 0x80, 0x01}, want: 16384, rest: []byte{}},
		{name: "max uint32", in: []byte{0xff, 0xff, 0xff, 0xff, 0x0f}, want: math.MaxUint32,
			rest: []byte{}},
		{name: "followed by continuation byte", in: []byte{0xc8, 0x01, 0xc8, 0x01},
			want: 200, rest: []byte{0xc8, 0x01}},
		{name: "followed by data", in: []byte{0x7f, 0x00}, want: 127, rest: []byte{0x00}},
		{name: "nil", in: nil, error: true},
		{name: "empty", in: []byte{}, error: true},
		{name: "truncated", in: []byte{0x80}, error: true},
		{name: "truncated multi byte", in: []byte{0x80, 0x80}, error: true},
		{name: "overlong", in: []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x01}, error: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rest, v, err := parseULEB128(tc.in)
			if tc.error {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, v)
			require.Equal(t, tc.rest, rest)
		})
	}
}

func TestParseVarinfoMultiByte(t *testing.T) {
	b := []byte{
		// "x": startpc 16384 (3 byte ULEB128), endpc 16389
		'x', 0x00, 0x80, 0x80, 0x01, 0x05,
		// "y": startpc 16384, endpc 16584 (2 byte ULEB128 followed by
		// a byte >= 0x80, the start of the next name)
		'y', 0x00, 0x00, 0xc8, 0x01,
		// "é" (UTF-8 0xc3 0xa9): startpc 16384, endpc 16385
		0xc3, 0xa9, 0x00, 0x00, 0x01,
		// "(for index)": startpc 16384, endpc 16394
		0x01, 0x00, 0x0a,
		// "z": startpc 16400, endpc 16401
		'z', 0x00, 0x10, 0x01,
		// VARNAME_END
		0x00,
	}
	for _, tc := range []struct {
		pc, slot uint32
		want     string
	}{
		{16383, 0, ""},
		{16384, 0, "x"},
		{16384, 1, "y"},
		{16384, 2, "é"},
		{16384, 3, "(for index)"},
		{16384, 4, ""},
		{16388, 0, "x"},
		{16389, 0, "y"},
		{16389, 1, "(for index)"},
		{16394, 0, "y"},
		{16394, 1, ""},
		{16400, 0, "y"},
		{16400, 1, "z"},
		{16584, 0, ""},
	} {
		s, err := parseVarinfo(b, tc.pc, tc.slot)
		require.NoError(t, err)
		require.Equal(t, tc.want, s, "pc %d slot %d", tc.pc, tc.slot)
	}

	// Every truncation must fail cleanly or return a valid result, but
	// never panic.
	for i := range b {
		for _, pc := range []uint32{0, 16384, 16400, 20000} {
			_, _ = parseVarinfo(b[:i], pc, 0)
		}
	}
	_, err := parseVarinfo(b[:len(b)-1], 20000, 0)
	require.Error(t, err)
}

func TestParseVarinfoMalformed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		in    []byte
		error bool
	}{
		// Prototypes without debug info have a nil varinfo.
		{name: "nil", in: nil},
		{name: "empty", in: []byte{}},
		{name: "end only", in: []byte{0x00}},
		{name: "name without terminator", in: []byte{'a', 'b'}, error: true},
		{name: "missing startpc", in: []byte{'a', 0x00}, error: true},
		{name: "truncated startpc", in: []byte{'a', 0x00, 0x80}, error: true},
		{name: "missing endpc", in: []byte{'a', 0x00, 0x00}, error: true},
		{name: "truncated endpc", in: []byte{'a', 0x00, 0x00, 0x80}, error: true},
		{name: "missing end marker", in: []byte{'a', 0x00, 0x00, 0x01}, error: true},
		{name: "builtin name missing startpc", in: []byte{0x01}, error: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseVarinfo(tc.in, 5, 0)
			if tc.error {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Empty(t, s)
		})
	}
}

func TestGetLine(t *testing.T) {
	const firstline = 10
	const sizebc = 4
	for _, tc := range []struct {
		name    string
		numline uint32
		p       proto
	}{
		{name: "8 bit", numline: 5, p: proto{lineinfo8: []uint8{1, 2, 3}}},
		{name: "16 bit", numline: 300, p: proto{lineinfo16: []uint16{1, 2, 3}}},
		{name: "32 bit", numline: 70000, p: proto{lineinfo32: []uint32{1, 2, 3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			p.lineinfo = 0x1000
			p.sizebc = sizebc
			p.firstline = firstline
			p.numline = tc.numline
			// pc 0 is the function header, which maps to the first line.
			require.Equal(t, uint32(firstline), p.getLine(0))
			require.Equal(t, uint32(firstline+1), p.getLine(1))
			require.Equal(t, uint32(firstline+2), p.getLine(2))
			require.Equal(t, uint32(firstline+3), p.getLine(3))
			require.Equal(t, firstline+tc.numline, p.getLine(sizebc))
			require.Equal(t, uint32(0), p.getLine(sizebc+1))

			// No debug info.
			p.lineinfo = 0
			require.Equal(t, uint32(0), p.getLine(1))
		})
	}

	var p *proto
	require.Equal(t, uint32(0), p.getLine(1))
}

// ins and insAD encode a LuaJIT instruction in ABC and AD format.
func ins(op, a, b, c uint32) uint32 {
	return op | a<<8 | c<<16 | b<<24
}

func insAD(op, a, d uint32) uint32 {
	return op | a<<8 | d<<16
}

func TestGetFunctionName(t *testing.T) {
	// local m = require("m"); print(); m:foo(); string.format(); <upvalue>()
	p := &proto{
		protoRaw: protoRaw{sizebc: 14},
		bc: []uint32{
			insAD(BC_FUNCF, 4, 0),
			insAD(BC_GGET, 0, 0), // 0 = require
			insAD(BC_KSTR, 1, 1),
			ins(BC_CALL, 0, 2, 2),
			insAD(BC_GGET, 1, 2), // 1 = print
			ins(BC_CALL, 1, 1, 1),
			ins(BC_TGETS, 1, 0, 3), // 1 = m.foo
			insAD(BC_MOV, 2, 0),
			ins(BC_CALL, 1, 1, 2),
			insAD(BC_GGET, 1, 4),   // 1 = string
			ins(BC_TGETS, 1, 1, 5), // 1 = string.format
			ins(BC_CALL, 1, 1, 1),
			insAD(BC_UGET, 1, 0), // 1 = upvalue 0
			ins(BC_CALL, 1, 1, 1),
		},
		constants:    []string{"require", "m", "print", "foo", "string", "format"},
		upvalueNames: []string{"helper"},
	}
	for _, withVarinfo := range []bool{false, true} {
		if withVarinfo {
			// "m" lives in slot 0 from pc 4.
			p.varinforaw = []byte{'m', 0x00, 0x04, 0x0a, 0x00}
		} else {
			p.varinforaw = nil
		}
		for _, tc := range []struct {
			pc   uint32
			want string
		}{
			{3, "require"},
			{5, "print"},
			{11, "string:format"},
			{13, "helper"},
		} {
			name, err := p.getFunctionName(tc.pc)
			require.NoError(t, err)
			require.Equal(t, tc.want, name, "pc %d", tc.pc)
		}
		name, err := p.getFunctionName(8)
		require.NoError(t, err)
		if withVarinfo {
			require.Equal(t, "m:foo", name)
		} else {
			require.Equal(t, "foo", name)
		}
	}

	// Out of range constants and upvalues must not panic.
	p.varinforaw = nil
	p.constants = nil
	p.upvalueNames = nil
	for pc := range p.sizebc + 1 {
		_, err := p.getFunctionName(pc)
		require.NoError(t, err)
	}
}

func TestValidateBytecode(t *testing.T) {
	require.Len(t, bcMode, BC__MAX)
	require.NoError(t, validateBytecode(nil))
	require.NoError(t, validateBytecode([]uint32{
		insAD(BC_FUNCF, 4, 0),
		insAD(BC_GGET, 0, 0),
		ins(BC_CALL, 0, 1, 1),
		insAD(BC_FUNCCW, 0, 0),
	}))
	require.Error(t, validateBytecode([]uint32{insAD(BC_FUNCF, 4, 0), BC__MAX}))
	require.Error(t, validateBytecode([]uint32{insAD(BC_FUNCF, 4, 0), 0xff}))
	require.Error(t, validateBytecode([]uint32{insAD(BC_GGET, 0, 0)}))

	// Builds with the BNOT..BSAR bytecodes number the header 7 higher. It is
	// rewritten to our numbering and the bitwise opcodes (BAND here) pass.
	bc := []uint32{insAD(BC_FUNCV+bcNumBitOps, 4, 0), ins(BC_FUNCF+1, 0, 1, 2)}
	require.NoError(t, validateBytecode(bc))
	require.Equal(t, insAD(BC_FUNCV, 4, 0), bc[0])
	require.Error(t, validateBytecode([]uint32{insAD(BC_FUNCC+bcNumBitOps, 0, 0)}))
}
