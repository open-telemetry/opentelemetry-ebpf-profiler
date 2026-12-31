// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"io/fs"
	"os"
	"runtime"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestGetCurrentNS_FileNotFound(t *testing.T) {
	_, _, err := getCurrentNS("/nonexistent/path/pid")
	require.Error(t, err)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestGetCurrentNS_ProcSelfNsPid(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("skipping: /proc/self/ns/pid is Linux-specific (GOOS=%s)", runtime.GOOS)
	}
	const procSelfNsPid = "/proc/self/ns/pid"
	if _, err := os.Stat(procSelfNsPid); err != nil {
		t.Skipf("skipping: %s not available: %v", procSelfNsPid, err)
	}
	dev, ino, err := getCurrentNS(procSelfNsPid)
	require.NoError(t, err)
	require.NotZero(t, dev, "pid namespace device should be non-zero")
	require.NotZero(t, ino, "pid namespace inode should be non-zero")
}

func TestPIDNamespaceTranslationMode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		mode    PIDNamespaceTranslationMode
		text    string
		invalid bool
	}{
		{name: "none", mode: PIDNamespaceTranslationModeNone, text: "none"},
		{name: "auto", mode: PIDNamespaceTranslationModeAuto, text: "auto"},
		{name: "exact", mode: PIDNamespaceTranslationModeExact, text: "exact"},
		{name: "recursive", mode: PIDNamespaceTranslationModeRecursive, text: "recursive"},
		{name: "invalid", invalid: true, text: "invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var m PIDNamespaceTranslationMode
			err := m.UnmarshalText([]byte(tt.text))
			if tt.invalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.mode, m)
			require.Equal(t, tt.text, m.String())
			require.NoError(t, m.Validate())
		})
	}
	require.Error(t, PIDNamespaceTranslationMode(99).Validate())
}

func TestParsePIDNamespaceLayoutMissingType(t *testing.T) {
	builder := &btf.Builder{}
	_, err := builder.Add(&btf.Struct{Name: "task_struct"})
	require.NoError(t, err)
	spec, err := builder.Spec()
	require.NoError(t, err)
	var layout support.PIDNamespaceLayout
	err = parsePIDNamespaceLayout(spec, &layout)
	require.Error(t, err)
	require.ErrorContains(t, err, "resolve kernel BTF type")
}

func TestPIDNamespaceVars(t *testing.T) {
	v := SysConfigVars{
		pid_ns_translation_mode: ebpfPIDNSTranslationModeRecursive,
		target_pid_ns_level:     2,
		target_pid_ns_dev:       123,
		target_pid_ns_inode:     456,
	}
	vars := v.pidNamespaceVars()
	expected := map[string]any{
		"pid_ns_translation_mode": ebpfPIDNSTranslationModeRecursive,
		"target_pid_ns_level":     uint32(2),
		"target_pid_ns_dev":       uint64(123),
		"target_pid_ns_inode":     uint64(456),
		"pid_namespace_layout":    support.PIDNamespaceLayout{},
	}
	require.Len(t, vars, len(expected))
	for _, sv := range vars {
		require.Contains(t, expected, sv.name)
		require.Equal(t, expected[sv.name], sv.val)
	}
}

func TestValidateSystemAnalysisResult(t *testing.T) {
	address := libpf.SymbolValue(0x1234)

	t.Run("not handled", func(t *testing.T) {
		err := validateSystemAnalysisResult(support.SystemAnalysis{Tid: 77}, address)
		require.Error(t, err)
		require.ErrorIs(t, err, errSystemAnalysisNotHandled)
		require.ErrorContains(t, err, "tid 77")
	})

	t.Run("helper failure", func(t *testing.T) {
		err := validateSystemAnalysisResult(support.SystemAnalysis{Err: -14}, address)
		require.Error(t, err)
		require.ErrorIs(t, err, errSystemAnalysisFailed)
		require.ErrorContains(t, err, "helper err=-14")
	})

	t.Run("success", func(t *testing.T) {
		err := validateSystemAnalysisResult(support.SystemAnalysis{}, address)
		require.NoError(t, err)
	})
}

func TestCalculateFieldOffsetFindsAnonymousCompositeMembers(t *testing.T) {
	u64Type := &btf.Int{Name: "u64", Size: 8}
	vmArea := &btf.Struct{
		Name: "vm_area_struct",
		Size: 64,
		Members: []btf.Member{
			{
				Name:   "vm_start",
				Type:   u64Type,
				Offset: btf.Bits(0),
			},
			{
				Type: &btf.Union{
					Size: 16,
					Members: []btf.Member{
						{
							Type: &btf.Struct{
								Size: 16,
								Members: []btf.Member{
									{
										Name:   "vm_flags",
										Type:   u64Type,
										Offset: btf.Bits(64),
									},
								},
							},
						},
					},
				},
				Offset: btf.Bits(128),
			},
		},
	}

	offset, err := calculateFieldOffset(vmArea, "vm_flags")
	require.NoError(t, err)
	require.Equal(t, uint(24), offset)
}

func TestParseSelfExecIDOffset(t *testing.T) {
	for _, tt := range []struct {
		name       string
		members    []btf.Member
		wantOffset uint32
		wantSize   uint8
	}{
		{
			name: "u64 field (5.7+ kernels)",
			members: []btf.Member{
				{Name: "pad", Type: &btf.Int{Name: "u64", Size: 8}, Offset: btf.Bits(0)},
				{Name: "self_exec_id", Type: &btf.Typedef{Name: "u64", Type: &btf.Int{Name: "unsigned long long", Size: 8}}, Offset: btf.Bits(64)},
			},
			wantOffset: 8,
			wantSize:   8,
		},
		{
			name: "u32 field (pre-5.7 kernels)",
			members: []btf.Member{
				{Name: "pad", Type: &btf.Int{Name: "u32", Size: 4}, Offset: btf.Bits(0)},
				{Name: "self_exec_id", Type: &btf.Typedef{Name: "u32", Type: &btf.Int{Name: "unsigned int", Size: 4}}, Offset: btf.Bits(96)},
			},
			wantOffset: 12,
			wantSize:   4,
		},
		{
			name:       "missing field leaves zero",
			members:    []btf.Member{{Name: "other", Type: &btf.Int{Name: "u64", Size: 8}, Offset: btf.Bits(0)}},
			wantOffset: 0,
			wantSize:   0,
		},
		{
			name: "unexpected width leaves zero",
			members: []btf.Member{
				{Name: "self_exec_id", Type: &btf.Int{Name: "u16", Size: 2}, Offset: btf.Bits(32)},
			},
			wantOffset: 0,
			wantSize:   0,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			builder := &btf.Builder{}
			_, err := builder.Add(&btf.Struct{Name: "task_struct", Size: 32, Members: tt.members})
			require.NoError(t, err)
			spec, err := builder.Spec()
			require.NoError(t, err)
			var taskStruct *btf.Struct
			require.NoError(t, spec.TypeByName("task_struct", &taskStruct))

			var vars SysConfigVars
			parseSelfExecIDOffset(taskStruct, &vars)
			require.Equal(t, tt.wantOffset, vars.task_self_exec_id_offset)
			require.Equal(t, tt.wantSize, vars.task_self_exec_id_size)
		})
	}
}
