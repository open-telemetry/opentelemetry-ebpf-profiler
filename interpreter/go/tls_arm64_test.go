//go:build arm64

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang // import "go.opentelemetry.io/ebpf-profiler/interpreter/go"

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/testsupport"
)

func TestExtractRuntimeIsCgo(t *testing.T) {
	tests := map[string]struct {
		fixture        string
		wantRuntimeCgo bool
	}{
		"nocgo binary": {
			fixture:        "integrationtests/pprof_stable",
			wantRuntimeCgo: false,
		},
		"buildinfo cgo without runtime cgo": {
			fixture:        "integrationtests/pprof_stable_buildinfo_cgo",
			wantRuntimeCgo: false,
		},
		"runtime cgo": {
			fixture:        "integrationtests/pprof_stable_cgo",
			wantRuntimeCgo: true,
		},
		"runtime cgo pie": {
			fixture:        "integrationtests/pprof_stable_cgo_pie",
			wantRuntimeCgo: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testsupport.RequireGeneratedTestFile(t, tt.fixture)

			f, err := pfelf.Open(tt.fixture)
			require.NoError(t, err)
			defer f.Close()

			pclntab, err := elfunwindinfo.NewGopclntab(f)
			require.NoError(t, err)
			defer pclntab.Close()

			syms := []libpf.Symbol{{Name: "runtime.load_g.abi0"}}
			require.NoError(t, pclntab.LookupSymbols(syms))
			if syms[0].Address == 0 {
				syms = []libpf.Symbol{{Name: "runtime.load_g"}}
				require.NoError(t, pclntab.LookupSymbols(syms))
			}
			require.NotZero(t, syms[0].Address)

			pc := int64(syms[0].Address)
			b := make([]byte, 32)
			_, err = f.ReadAt(b, pc)
			require.NoError(t, err)

			runtimeCgo, consumed, err := extractRuntimeIsCgo(f, b, pc)
			require.NoError(t, err, "runtime.load_g prologue decode failed; Go runtime layout may have changed")
			require.Equal(t, 8, consumed)
			require.Equal(t, tt.wantRuntimeCgo, runtimeCgo)
		})
	}
}
