// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package elfunwindinfo

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
)

func TestMatchMuslAsmARM(t *testing.T) {
	syscallCp, clone, unmapself := muslAsmFuncsARM[0], muslAsmFuncsARM[1], muslAsmFuncsARM[2]
	cancel := []byte{0xd9, 0x02, 0x00, 0x14} // b __cancel
	cloneChild := make([]byte, 20)

	// Layout of the Alpine musl 1.2.6-r7
	code := slices.Concat(unmapself.code, clone.code, cloneChild, syscallCp.code, cancel)
	assert.ElementsMatch(t, []sdtypes.BasicBlock{
		{Start: 0x60c88, End: 0x60c98, Deltas: unmapself.deltas},
		{Start: 0x60c98, End: 0x60cd0, Deltas: clone.deltas},
		{Start: 0x60cd4, End: 0x60d04, Deltas: syscallCp.deltas},
	}, matchMuslAsmARM(code, 0x60c88))

	restoreRt := muslAsmFuncsARM[3]
	assert.Equal(t, []sdtypes.BasicBlock{
		{Start: 0x51c44, End: 0x51c4c, Deltas: restoreRt.deltas},
	}, matchMuslAsmARM(slices.Concat(make([]byte, 0x38), restoreRt.code, make([]byte, 40)), 0x51c0c))

	assert.Empty(t, matchMuslAsmARM(syscallCp.code, 0x1000), "truncated function")
	assert.Empty(t, matchMuslAsmARM(make([]byte, 128), 0x1000))
}
