// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package process

import (
	"debug/elf"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

//nolint:lll
var testMappings = `55fe82710000-55fe8273c000 r--p 00000000 fd:01 1068432                    /tmp/usr_bin_seahorse
55fe8273c000-55fe827be000 r-xp 0002c000 fd:01 1068432                    /tmp/usr_bin_seahorse
55fe827be000-55fe82836000 r--p 000ae000 fd:01 1068432                    /tmp/usr_bin_seahorse
55fe82836000-55fe8283d000 r--p 00125000 fd:01 1068432                    /tmp/usr_bin_seahorse
55fe8283d000-55fe8283e000 rw-p 0012c000 fd:01 1068432                    /tmp/usr_bin_seahorse
7f63c8c3e000-7f63c8de0000 r-xp 00085000 08:01 1048922                    /tmp/usr_lib_x86_64-linux-gnu_libcrypto.so.1.1
7f63c8ebf000-7f63c8fef000 r-xp 0001c000 1fd:2ff 1075944                  /tmp/usr_lib_x86_64-linux-gnu_libopensc.so.6.0.0
7f63c8eef000-7f63c8fdf000 r-xp 0001c000 1fd:01
7f63c8eef000-7f63c8fdf000 r-xp 0001c000 1fd.01 1075944
7f63c8eef000-7f63c8fdf000 r- 0001c000 1fd:01 1075944
7f63c8eef000 r-xp 0001c000 1fd:01 1075944
7f8b929f0000-7f8b92a00000 r-xp 00000000 00:00 0
7f8b92a00000-7f8b92b00000 ---p 00000000 00:00 0`

var allExpectedMappings = []RawMapping{
	{
		Vaddr:      0x55fe82710000,
		Device:     unix.Mkdev(0xfd, 0x01),
		Flags:      elf.PF_R,
		Inode:      1068432,
		Length:     0x2c000,
		FileOffset: 0,
		Path:       "/tmp/usr_bin_seahorse",
	},
	{
		Vaddr:      0x55fe8273c000,
		Device:     unix.Mkdev(0xfd, 0x01),
		Flags:      elf.PF_R + elf.PF_X,
		Inode:      1068432,
		Length:     0x82000,
		FileOffset: 0x2c000,
		Path:       "/tmp/usr_bin_seahorse",
	},
	{
		Vaddr:      0x55fe827be000,
		Device:     unix.Mkdev(0xfd, 0x01),
		Flags:      elf.PF_R,
		Inode:      1068432,
		Length:     0x78000,
		FileOffset: 0xae000,
		Path:       "/tmp/usr_bin_seahorse",
	},
	{
		Vaddr:      0x55fe82836000,
		Device:     unix.Mkdev(0xfd, 0x01),
		Flags:      elf.PF_R,
		Inode:      1068432,
		Length:     0x7000,
		FileOffset: 0x125000,
		Path:       "/tmp/usr_bin_seahorse",
	},
	{
		Vaddr:      0x55fe8283d000,
		Device:     unix.Mkdev(0xfd, 0x01),
		Flags:      elf.PF_R + elf.PF_W,
		Inode:      1068432,
		Length:     0x1000,
		FileOffset: 0x12c000,
		Path:       "/tmp/usr_bin_seahorse",
	},
	{
		Vaddr:      0x7f63c8c3e000,
		Device:     unix.Mkdev(0x08, 0x01),
		Flags:      elf.PF_R + elf.PF_X,
		Inode:      1048922,
		Length:     0x1A2000,
		FileOffset: 544768,
		Path:       "/tmp/usr_lib_x86_64-linux-gnu_libcrypto.so.1.1",
	},
	{
		Vaddr:      0x7f63c8ebf000,
		Device:     unix.Mkdev(0x1fd, 0x2ff),
		Flags:      elf.PF_R + elf.PF_X,
		Inode:      1075944,
		Length:     0x130000,
		FileOffset: 114688,
		Path:       "/tmp/usr_lib_x86_64-linux-gnu_libopensc.so.6.0.0",
	},
	{
		Vaddr:      0x7f8b929f0000,
		Device:     0x0,
		Flags:      elf.PF_R + elf.PF_X,
		Inode:      0,
		Length:     0x10000,
		FileOffset: 0,
		Path:       "",
	},
	{
		Vaddr:      0x7f8b92a00000,
		Device:     0x0,
		Flags:      0,
		Inode:      0,
		Length:     0x100000,
		FileOffset: 0,
		Path:       "",
	},
}

func getTestMappings(t *testing.T, mapsFile io.Reader) ([]RawMapping, uint32, error) {
	t.Helper()

	mappings := make([]RawMapping, 0, 32)
	numParseErrors, err := iterateMappings(mapsFile, func(m RawMapping) bool {
		m.Path = libpf.Intern(m.Path).String()
		mappings = append(mappings, m)
		return true
	})
	return mappings, numParseErrors, err
}

func getTestMappingsFromProcess(t *testing.T, process Process) ([]RawMapping, uint32, error) {
	t.Helper()

	mappings := make([]RawMapping, 0, 32)
	numParseErrors, err := process.IterateMappings(func(m RawMapping) bool {
		m.Path = libpf.Intern(m.Path).String()
		mappings = append(mappings, m)
		return true
	})
	return mappings, numParseErrors, err
}

func TestParseMappings(t *testing.T) {
	mappings, numParseErrors, err := getTestMappings(t, strings.NewReader(testMappings))
	require.NoError(t, err)
	require.Equal(t, uint32(4), numParseErrors)
	assert.Equal(t, allExpectedMappings, mappings)
}

func TestMappingPredicates(t *testing.T) {
	tests := []struct {
		name      string
		m         RawMapping
		wantAnon  bool
		wantFile  bool
		wantMemFD bool
		wantVDSO  bool
	}{
		{"anonymous", RawMapping{}, true, false, false, false},
		{"file-backed", RawMapping{Path: "/usr/lib/foo.so"}, false, true, false, false},
		{"memfd", RawMapping{Path: "/memfd:jit"}, true, false, true, false},
		{"vdso", RawMapping{Path: VdsoPathName}, false, false, false, true},
		{"/dev/zero normalized", RawMapping{Inode: 42, Device: 1}, true, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantAnon, tt.m.IsAnonymous(), "IsAnonymous")
			assert.Equal(t, tt.wantFile, tt.m.IsFileBacked(), "IsFileBacked")
			assert.Equal(t, tt.wantMemFD, tt.m.IsMemFD(), "IsMemFD")
			assert.Equal(t, tt.wantVDSO, tt.m.IsVDSO(), "IsVDSO")
		})
	}
}

func TestNewPIDOfSelf(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("unsupported os %s", runtime.GOOS)
	}
	pid := libpf.PID(os.Getpid())
	pr := New(pid, pid)
	assert.NotNil(t, pr)

	mappings, numParseErrors, err := getTestMappingsFromProcess(t, pr)
	require.NoError(t, err)
	require.Equal(t, uint32(0), numParseErrors)
	assert.NotEmpty(t, mappings)
}

//nolint:lll
func TestExtractContainerID(t *testing.T) {
	tests := []struct {
		line                string
		expectedContainerID string
	}{
		// cgroup v2
		{
			line:                "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podf6f2d169_f2ae_4afa-95ed_06ff2ed6b288.slice/cri-containerd-b4d6d161c62525d726fa394b27df30e14f8ea5646313ada576b390de70cfc8cc.scope",
			expectedContainerID: "b4d6d161c62525d726fa394b27df30e14f8ea5646313ada576b390de70cfc8cc",
		},
		{
			line:                "0::/kubepods/besteffort/pod05e102bf-8744-4942-a241-9b6f07983a53/f52a212505a606972cf8614c3cb856539e71b77ecae33436c5ac442232fbacf8",
			expectedContainerID: "f52a212505a606972cf8614c3cb856539e71b77ecae33436c5ac442232fbacf8",
		},
		{
			line:                "0::/kubepods/besteffort/pod897277d4-5e6f-4999-a976-b8340e8d075e/crio-a4d6b686848a610472a2eed3ae20d4d64b6b4819feb9fdfc7fd7854deaf59ef3",
			expectedContainerID: "a4d6b686848a610472a2eed3ae20d4d64b6b4819feb9fdfc7fd7854deaf59ef3",
		},
		{
			line:                "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod4c9f1974_5c46_44c2_b42f_3bbf0e98eef9.slice/cri-containerd-bacb920470900725e0aa7d914fee5eb0854315448b024b6b8420ad8429c607ba.scope",
			expectedContainerID: "bacb920470900725e0aa7d914fee5eb0854315448b024b6b8420ad8429c607ba",
		},
		{
			line: "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-868f9513-eee8-457d-8e36-1b37ae8ae622.scope",
		},
		{
			line: "0::/../../user.slice/user-501.slice/session-3.scope",
		},
		{
			line:                "0::/system.slice/docker-b1eba9dfaeba29d8b80532a574a03ea3cac29384327f339c26da13649e2120df.scope/init",
			expectedContainerID: "b1eba9dfaeba29d8b80532a574a03ea3cac29384327f339c26da13649e2120df",
		},
		// cgroup v1
		{
			line:                "11:memory:/kubepods/besteffort/poda9c80282-3f6b-4d5b-84d5-a137a6668011/ed89697807a981b82f6245ac3a13be232c1e13435d52bc3f53060d61babe1997",
			expectedContainerID: "ed89697807a981b82f6245ac3a13be232c1e13435d52bc3f53060d61babe1997",
		},
		{
			line:                "11:cpucpuacct:/system.slice/containerd.service/kubepods-besteffort-pod86811ae3_b633_4eb8_a508_e3eae190f6ce.slice:cri-containerd:da1bdd84c8b25938081afe48da7075e2a211d2b1a62e01c894b4e5f3ffab670a",
			expectedContainerID: "da1bdd84c8b25938081afe48da7075e2a211d2b1a62e01c894b4e5f3ffab670a",
		},
		{
			line:                "1:name=systemd:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podf6f2d169_f2ae_4afa_95ed_06ff2ed6b288.slice/cri-containerd-b4d6d161c62525d726fa394b27df30e14f8ea5646313ada576b390de70cfc8cc.scope",
			expectedContainerID: "b4d6d161c62525d726fa394b27df30e14f8ea5646313ada576b390de70cfc8cc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.expectedContainerID, func(t *testing.T) {
			reader := strings.NewReader(tc.line)
			gotContainerID, err := parseContainerID(reader)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedContainerID, gotContainerID.String())
		})
	}
}

func TestNewEnvVarsEnricher(t *testing.T) {
	env := []string{"FOO=foo", "OTEL_SERVICE_NAME=svc", "BAR=bar", "malformed"}

	tests := map[string]struct {
		reported     libpf.Set[string]
		internal     libpf.Set[string]
		wantReported map[libpf.String]libpf.String
		wantInternal map[libpf.String]libpf.String
	}{
		"disjoint sets": {
			reported: libpf.Set[string]{"FOO": {}},
			internal: libpf.Set[string]{"OTEL_SERVICE_NAME": {}},
			wantReported: map[libpf.String]libpf.String{
				libpf.Intern("FOO"): libpf.Intern("foo"),
			},
			wantInternal: map[libpf.String]libpf.String{
				libpf.Intern("OTEL_SERVICE_NAME"): libpf.Intern("svc"),
			},
		},
		"name in both sets lands in both": {
			reported: libpf.Set[string]{"OTEL_SERVICE_NAME": {}},
			internal: libpf.Set[string]{"OTEL_SERVICE_NAME": {}},
			wantReported: map[libpf.String]libpf.String{
				libpf.Intern("OTEL_SERVICE_NAME"): libpf.Intern("svc"),
			},
			wantInternal: map[libpf.String]libpf.String{
				libpf.Intern("OTEL_SERVICE_NAME"): libpf.Intern("svc"),
			},
		},
		"requested name absent from environ": {
			reported: libpf.Set[string]{"ABSENT": {}},
			internal: libpf.Set[string]{},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/environ",
				[]byte(strings.Join(env, "\000")+"\000"), 0o600))

			var meta Meta
			NewEnvVarsEnricher(tt.reported, tt.internal).EnrichMeta(dir+"/", &meta)
			assert.Equal(t, tt.wantReported, meta.EnvVariables)
			assert.Equal(t, tt.wantInternal, meta.InternalEnvVariables)
		})
	}
}

// A mapping that disappears between reading /proc/PID/maps and opening its
// map_files entry (e.g. ld.so splitting a library's initial mapping during
// dlopen) must report os.ErrNotExist: the process manager caches every other
// ELF info error, which would hide the library until the cache entry expires.
func TestCalculateMappingFileIDNotExist(t *testing.T) {
	pid := libpf.PID(os.Getpid())
	sp := New(pid, pid).(*systemProcess)
	sp.procBase = t.TempDir() + "/"

	_, err := sp.CalculateMappingFileID(&RawMapping{
		Vaddr:  0x10000,
		Length: 0x42000,
		Inode:  47,
		Path:   "/usr/lib/libfoo.so",
	})
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestGetMappingFileMainThreadExitFallback(t *testing.T) {
	const (
		pid = libpf.PID(100)
		tid = libpf.PID(200)
	)
	dir := t.TempDir()
	rootDir := dir + "/task/200/root"
	require.NoError(t, os.MkdirAll(rootDir, 0o700))
	filePath := rootDir + "/libfoo.so"
	require.NoError(t, os.WriteFile(filePath, []byte("payload"), 0o600))

	var st unix.Stat_t
	require.NoError(t, unix.Stat(filePath, &st))
	m := &RawMapping{
		Vaddr:  0x10000,
		Length: 0x1000,
		Device: uint64(st.Dev),
		Inode:  st.Ino,
		Path:   "libfoo.so",
	}

	t.Run("leader exited uses task root", func(t *testing.T) {
		require.NoError(t, os.WriteFile(dir+"/maps", nil, 0o600))
		sp := New(pid, tid).(*systemProcess)
		sp.procBase = dir + "/"

		f, err := sp.getMappingFile(m)
		require.NoError(t, err)
		defer f.Close()
		require.True(t, sp.mainThreadExit)
	})

	t.Run("leader alive keeps ErrNotExist", func(t *testing.T) {
		require.NoError(t, os.WriteFile(dir+"/maps", []byte("1000-2000 r-xp 0 0:0 0\n"), 0o600))
		sp := New(pid, tid).(*systemProcess)
		sp.procBase = dir + "/"

		_, err := sp.getMappingFile(m)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.False(t, sp.mainThreadExit)
	})
}
