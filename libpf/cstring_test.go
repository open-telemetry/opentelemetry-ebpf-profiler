// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReadCString(t *testing.T) {
	long := strings.Repeat("x", 1000)
	tooLong := strings.Repeat("y", maxCStringLen+10)
	r := bytes.NewReader([]byte("foo\x00\x00" + long + "\x00" + tooLong + "\x00bar"))
	limit := r.Size()
	tooLongOff := int64(6 + len(long))
	barOff := tooLongOff + int64(len(tooLong)) + 1

	var scratch [128]byte
	for _, test := range []struct {
		name   string
		off    int64
		limit  int64
		want   string
		wantOk bool
	}{
		{"short", 0, limit, "foo", true},
		{"empty", 4, limit, "", true},
		{"spansChunks", 5, limit, long, true},
		{"terminatorAtLimit", 0, 3, "", false},
		{"exceedsMaxLen", tooLongOff, limit, "", false},
		{"unterminated", barOff, limit, "", false},
		{"negativeOffset", -1, limit, "", false},
		{"pastEnd", limit + 1, limit + 10, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, ok := ReadCString(r, test.off, test.limit)
			assert.Equal(t, test.wantOk, ok)
			assert.Equal(t, test.want, s)

			is, iok := InternCString(r, test.off, test.limit, scratch[:])
			assert.Equal(t, test.wantOk, iok)
			if test.wantOk {
				assert.Equal(t, test.want, is.String())
			} else {
				assert.Equal(t, NullString, is)
			}
		})
	}
}
