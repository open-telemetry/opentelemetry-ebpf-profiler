// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"sync"
)

// Buffer sizes GetBuffer serves from pools.
const (
	Size4k  = 4096
	Size64k = 65536
)

var pool4k = sync.Pool{
	New: func() any {
		return new([Size4k]byte)
	},
}

var pool64k = sync.Pool{
	New: func() any {
		return new([Size64k]byte)
	},
}

// GetBuffer returns a byte slice of length sz. The Size* sizes
// are served from pools, contents are not zeroed.
func GetBuffer(sz int) []byte {
	switch sz {
	case Size4k:
		return pool4k.Get().(*[Size4k]byte)[:sz]
	case Size64k:
		return pool64k.Get().(*[Size64k]byte)[:sz]
	default:
		return make([]byte, sz)
	}
}

// PutBuffer donates a buffer to the pool. The buffer capacity is used
// to determine if the buffer can be pooled. The caller must not use
// the buffer or any slice referring to it after this call.
func PutBuffer(buf []byte) {
	switch cap(buf) {
	case Size4k:
		pool4k.Put((*[Size4k]byte)(buf[:Size4k]))
	case Size64k:
		pool64k.Put((*[Size64k]byte)(buf[:Size64k]))
	}
}
