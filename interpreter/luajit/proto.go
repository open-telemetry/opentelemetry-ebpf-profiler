// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package luajit // import "go.opentelemetry.io/ebpf-profiler/interpreter/luajit"

import (
	"errors"
	"fmt"
	"unicode/utf8"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

const (
	sizeofGCstr   = 24
	sizeofGCproto = 104
	stringGCType  = 4
	// maxProtoSize caps GCproto.sizept, the size of the whole allocation
	// including bytecode, constants and debug info, to keep memory use in
	// check. Everything read from a proto must lie inside it. Larger protos
	// are not parsed, so their frames are left without names and lines.
	maxProtoSize = 1 << 20
)

type GCobj struct {
	_   uint64 // nextgc
	_   byte   // marked
	gct byte
}

// GCproto minus first 8 bytes.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_obj.h#L372
// All the pointers (except chunkname) are pointers to extra space at the end of the GCproto object
// so we could try to be clever and read the whole thing at once if we needed to reduce remotememory
// traffic.
type protoRaw struct {
	// nextgc uint64    /*      0      |       8 */
	_      byte   /*      8      |       1 */
	_      byte   /*      9      |       1 */
	_      byte   /*     10      |       1 */
	_      byte   /*     11      |       1 */
	sizebc uint32 /*     12      |       4 */
	_      uint32 /*     16      |       4 */
	/* XXX  4-byte hole      */
	_         uint64        /*     24      |       8 */
	k         libpf.Address /*     32      |       8 */
	_         uint64        /*     40      |       8 */
	sizekgc   uint32        /*     48      |       4 */
	_         uint32        /*     52      |       4 */
	sizept    uint32        /*     56      |       4 */
	sizeuv    uint8         /*     60      |       1 */
	_         uint8         /*     61      |       1 */
	_         uint16        /*     62      |       2 */
	chunkname libpf.Address /*     64      |       8 */
	firstline uint32        /*     72      |       4 */
	numline   uint32        /*     76      |       4 */
	lineinfo  libpf.Address /*     80      |       8 */
	uvinfo    libpf.Address /*     88      |       8 */
	varinfo   libpf.Address /*     96      |       8 */
}

// proto is a userland cached version of LuaJIT's GCproto object which is
// contains all the static data for a function. A function on the stack
// will be a GCfunc which is basically a GCproto pointer and any captured
// upvalues.
type proto struct {
	protoRaw
	ptAddr       libpf.Address
	name         string
	bc           []uint32
	lineinfo8    []uint8
	lineinfo16   []uint16
	lineinfo32   []uint32
	upvalueNames []string
	// the underlying byte array is used as a
	// backing store for `string` objects, so
	// it must not be mutated!
	varinforaw []byte
	constants  []string
}

// newProto creates a proto from a GCproto* by reading memory remotely.
func newProto(rm remotememory.RemoteMemory, pt libpf.Address) (*proto, error) {
	p := &proto{ptAddr: pt}
	if err := rm.Read(pt+8, pfunsafe.FromPointer(&p.protoRaw)); err != nil {
		return nil, err
	}

	if p.sizept < sizeofGCproto || p.sizept > maxProtoSize {
		return nil, fmt.Errorf("invalid GCproto size %d", p.sizept)
	}

	// reading memory from a remote process is always dicey, validate
	// we're looking at a GCproto object by checking that the debugging
	// info pointers are valid internal pointers or NULL.
	end := pt + libpf.Address(p.sizept)
	bad := func(addr libpf.Address) bool {
		return addr != 0 && (addr < pt || addr >= end)
	}
	if bad(p.lineinfo) || bad(p.uvinfo) || bad(p.varinfo) {
		return nil, errors.New("invalid GCproto object")
	}
	// The debug info is either absent (all NULL, e.g. stripped bytecode) or
	// laid out back to back as lineinfo, uvinfo, varinfo. The section sizes
	// below are derived from that layout, so reject anything else.
	hasDebugInfo := p.lineinfo != 0 || p.uvinfo != 0 || p.varinfo != 0
	if hasDebugInfo && (p.lineinfo == 0 || p.uvinfo < p.lineinfo || p.varinfo < p.uvinfo) {
		return nil, errors.New("invalid GCproto debug info pointers")
	}

	// string data is stored after the GCstr object
	p.name = rm.String(p.chunkname + sizeofGCstr)
	if !utf8.ValidString(p.name) {
		return nil, errors.New("invalid chunkname string")
	}

	// This should never be empty string.
	if p.name == "" {
		return nil, errors.New("invalid chunkname string")
	}

	// The bytecode follows the GCproto header and comes before the
	// constants and debug info.
	// https://github.com/openresty/luajit2/blob/7952882d/src/lj_parse.c#L1583
	bcEnd := pt + sizeofGCproto + libpf.Address(p.sizebc)*4
	if p.sizebc == 0 || bcEnd > end || (hasDebugInfo && p.lineinfo < bcEnd) {
		return nil, errors.New("invalid bytecode size")
	}

	p.bc = make([]uint32, p.sizebc)
	// bytecode starts at end of GCproto object
	// https://github.com/openresty/luajit2/blob/7952882d/src/lj_obj.h#L420
	if err := rm.Read(p.ptAddr+sizeofGCproto, pfunsafe.FromSlice(p.bc)); err != nil {
		return nil, err
	}
	if err := validateBytecode(p.bc); err != nil {
		return nil, err
	}
	// lineinfo has no entry for the leading FUNC* header instruction, so it
	// holds sizebc-1 entries.
	// https://github.com/openresty/luajit2/blob/7952882d/src/lj_parse.c#L1420
	if p.lineinfo != 0 && p.sizebc > 1 {
		nli := p.sizebc - 1
		width := uint32(4)
		if p.numline < 256 {
			width = 1
		} else if p.numline < 65536 {
			width = 2
		}
		if p.lineinfo+libpf.Address(nli*width) > p.uvinfo {
			return nil, errors.New("invalid GCproto lineinfo size")
		}
		if p.numline < 256 {
			p.lineinfo8 = make([]uint8, nli)
			if err := rm.Read(p.lineinfo, pfunsafe.FromSlice(p.lineinfo8)); err != nil {
				return nil, err
			}
		} else if p.numline < 65536 {
			p.lineinfo16 = make([]uint16, nli)
			if err := rm.Read(p.lineinfo, pfunsafe.FromSlice(p.lineinfo16)); err != nil {
				return nil, err
			}
		} else {
			p.lineinfo32 = make([]uint32, nli)
			if err := rm.Read(p.lineinfo, pfunsafe.FromSlice(p.lineinfo32)); err != nil {
				return nil, err
			}
		}
	}

	if p.sizekgc > 0 {
		// The GC constants are the GCRefs just below k.
		kgc := p.k - libpf.Address(p.sizekgc)*8
		if p.k > end || kgc > p.k || kgc < bcEnd {
			return nil, errors.New("invalid GCproto constant count")
		}
		objs := make([]libpf.Address, p.sizekgc)
		p.constants = make([]string, p.sizekgc)
		if err := rm.Read(kgc, pfunsafe.FromSlice(objs)); err != nil {
			return nil, err
		}
		for i, c := range objs {
			var gco GCobj
			if err := rm.Read(c, pfunsafe.FromPointer(&gco)); err != nil {
				return nil, err
			}
			if gco.gct == stringGCType {
				str := rm.String(objs[i] + sizeofGCstr)
				p.constants[len(objs)-i-1] = str
			}
		}
	}

	//https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L225
	if p.uvinfo != 0 {
		// lineinfo/uvinfo/varinfo are all either null or set so we can calculate lengths from them
		lenuv := p.varinfo - p.uvinfo
		b := make([]byte, lenuv)
		if err := rm.Read(p.uvinfo, pfunsafe.FromSlice(b)); err != nil {
			return nil, err
		}
		p.upvalueNames = []string{}
		for len(b) > 0 {
			var name string
			var err error
			// this is safe: b never escapes the containing block and
			// within that block is never mutated.
			b, name, err = unsafeParseString(b)
			if err != nil {
				return nil, fmt.Errorf("malformed data while parsing upvalue names: %w", err)
			}
			b = b[1:] // skip null terminator
			p.upvalueNames = append(p.upvalueNames, name)
		}
		if p.sizeuv != uint8(len(p.upvalueNames)) {
			return nil, errors.New("invalid upvalue count")
		}
	}

	// varinfo is a pointer to data colocated with GCproto, its at the end
	// and its length isn't stored, but it can be derived by subtracting the
	// end of the object from the varinfo pointer.
	if p.varinfo != 0 {
		varinfolen := (p.ptAddr + libpf.Address(p.sizept)) - p.varinfo
		p.varinforaw = make([]byte, varinfolen)
		if err := rm.Read(p.varinfo, pfunsafe.FromSlice(p.varinforaw)); err != nil {
			return nil, err
		}
	}

	return p, nil
}

// bcNumBitOps is the number of bitwise opcodes (BNOT..BSAR) that some
// LuaJIT 2.1 builds, e.g. the one in openresty 1.31.9.1, insert before
// BC_FUNCF, shifting the FUNC* opcodes up.
const bcNumBitOps = 7

// validateBytecode checks the opcodes so the bytecode helpers can index bcMode
// without bounds checks, like LuaJIT does. The leading FUNC* header may use
// either numbering and is rewritten to the one bcMode uses. The bitwise
// opcodes are below BC__MAX and alias the FUNC* entries in bcMode. They are
// special cased in bcModeAIsDst as bcMode has no entries for them.
func validateBytecode(bc []uint32) error {
	if len(bc) == 0 {
		return nil
	}
	switch op := bcOp(bc[0]); {
	case op >= BC_FUNCF && op <= BC_JFUNCV:
	case op >= BC_FUNCF+bcNumBitOps && op <= BC_JFUNCV+bcNumBitOps:
		bc[0] -= bcNumBitOps
	default:
		return fmt.Errorf("invalid function header opcode %d", op)
	}
	for i, ins := range bc[1:] {
		if op := bcOp(ins); op >= BC__MAX {
			return fmt.Errorf("invalid opcode %d at bytecode position %d", op, i+1)
		}
	}
	return nil
}

func (p *proto) getName() string {
	if p == nil {
		return ""
	}
	return p.name
}

// getLine returns the source line for bytecode position pc, or 0 if it is
// unknown. pc 0 is the FUNC* header instruction, which has no lineinfo entry.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L123
func (p *proto) getLine(pc uint32) uint32 {
	if p == nil || p.lineinfo == 0 || pc > p.sizebc {
		return 0
	}
	first := p.firstline
	if pc == p.sizebc {
		return first + p.numline
	}
	if pc == 0 {
		return first
	}
	pc--
	switch {
	case p.numline < 256:
		if int(pc) < len(p.lineinfo8) {
			return first + uint32(p.lineinfo8[pc])
		}
	case p.numline < 65536:
		if int(pc) < len(p.lineinfo16) {
			return first + uint32(p.lineinfo16[pc])
		}
	default:
		if int(pc) < len(p.lineinfo32) {
			return first + p.lineinfo32[pc]
		}
	}
	return 0
}

func (p *proto) getVarname(slot, pc uint32) (string, error) {
	return parseVarinfo(p.varinforaw, pc, slot)
}

func (p *proto) getUpvalueName(slot uint32) string {
	if int(slot) >= len(p.upvalueNames) {
		return ""
	}
	return p.upvalueNames[slot]
}

func (p *proto) getConstant(idx uint32) string {
	if int(idx) >= len(p.constants) {
		return ""
	}
	return p.constants[idx]
}

// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L259
func (p *proto) getSlotName(pc, slot uint32) (string, error) {
restart:
	if pc == 0 || pc >= p.sizebc {
		return "", nil
	}
	name, err := p.getVarname(slot, pc)
	if err != nil {
		return "", err
	}
	if name != "" {
		return name, nil
	}
	// Walk the lua instructions backwards to find the name used to put the function in the slot
	pc--
	for ; pc > 0; pc-- {
		ins := p.bc[pc]
		op := bcOp(ins)
		ra := bcA(ins)
		if bcModeAIsBase(op) {
			if slot >= ra && (op != BC_KNIL || slot <= bcD(ins)) {
				return "", nil
			}
		} else if bcModeAIsDst(op) && ra == slot {
			switch op {
			case BC_MOV:
				if ra == slot {
					slot = bcD(ins)
					goto restart
				}
			case BC_GGET:
				return p.getConstant(bcD(ins)), nil
			case BC_TGETS:
				method := p.getConstant(bcC(ins))
				table, err := p.getSlotName(pc, bcB(ins))
				if err != nil {
					return "", err
				}
				if table != "" {
					return table + ":" + method, nil
				}
				return method, nil
			case BC_UGET:
				return p.getUpvalueName(bcD(ins)), nil
			default:
				return "", nil
			}
		}
	}

	return "", nil
}

func (p *proto) getFunctionName(pc uint32) (string, error) {
	if p == nil {
		return "main", nil
	}
	if pc >= p.sizebc {
		// TODO: can we get a better pc for JIT frames?
		pc = 0
	}
	slot, metaname := getSlotOrMetaname(p.bc[pc])
	if metaname != "" {
		return metaname, nil
	}
	return p.getSlotName(pc, slot)
}

// maxULEB128Len is the longest encoding of a uint32 as ULEB128.
const maxULEB128Len = 5

// parseULEB128 decodes a ULEB128 encoded number from the start of b and
// returns the remaining bytes and the number. It mirrors lj_buf_ruleb128,
// but returns an error instead of reading past the end of b.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_buf.c#L293
func parseULEB128(b []byte) ([]byte, uint32, error) {
	var v uint32
	for i := 0; i < len(b) && i < maxULEB128Len; i++ {
		c := b[i]
		v |= uint32(c&0x7f) << (7 * i)
		if c < 0x80 {
			return b[i+1:], v, nil
		}
	}
	return nil, 0, errors.New("truncated or overlong ULEB128 value")
}

// unsafeParseString gets the first null-terminated
// string from the buffer, and returns the rest of the buffer (starting with the null byte)
// along with the string.
//
// The original buffer is used as a backing store, so it must never be modified
// as long as the returned string is alive.
func unsafeParseString(b []byte) ([]byte, string, error) {
	for i, c := range b {
		if c == 0 {
			return b[i:], unsafe.String(unsafe.SliceData(b), i), nil
		}
	}
	return nil, "", errors.New("no null terminator in string")
}

var varnames = []string{
	"(for index)",
	"(for limit)",
	"(for step)",
	"(for generator)",
	"(for state)",
	"(for control)"}

// parseVarinfo returns the name of the local variable in slot at bytecode
// position pc, or "" if there is none. b is the varinfo section of a GCproto,
// which is nil if the prototype has no debug info.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L156
func parseVarinfo(b []byte, pc, slot uint32) (string, error) {
	if len(b) == 0 {
		return "", nil
	}
	var lastpc uint32
	for {
		if len(b) == 0 {
			return "", errors.New("malformed varinfo: missing terminator")
		}
		var name string
		vn := int(b[0])
		if vn <= len(varnames) {
			if vn == 0 {
				break
			}
		} else {
			// This is safe as long as the backing storage
			// of `b` is never mutated.  Currently we're
			// calling it on `proto.varinforaw` which is indeed never mutated.
			var err error
			b, name, err = unsafeParseString(b)
			if err != nil {
				return "", fmt.Errorf("malformed data while parsing varinfo: %w", err)
			}
		}
		// Skip the varname byte or the string's null terminator.
		b = b[1:]
		var pcdelta uint32
		var err error
		if b, pcdelta, err = parseULEB128(b); err != nil {
			return "", fmt.Errorf("malformed varinfo startpc: %w", err)
		}
		startpc := lastpc + pcdelta
		lastpc = startpc
		if startpc > pc {
			break
		}
		if b, pcdelta, err = parseULEB128(b); err != nil {
			return "", fmt.Errorf("malformed varinfo endpc: %w", err)
		}
		endpc := startpc + pcdelta
		if pc < endpc {
			if slot == 0 {
				if vn <= len(varnames) {
					return varnames[vn-1], nil
				}
				return name, nil
			}
			slot--
		}
	}
	return "", nil
}
