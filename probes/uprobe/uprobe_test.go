// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package uprobe

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/util"
)

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid",
			cfg:  Config{Target: "/usr/lib/libc.so.6", Symbol: "malloc"},
		},
		{
			name:    "missing target",
			cfg:     Config{Symbol: "malloc"},
			wantErr: true,
		},
		{
			name:    "missing symbol",
			cfg:     Config{Target: "/usr/lib/libc.so.6"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("Config.Validate(%+v): wantErr=%v, got err=%v", tc.cfg, tc.wantErr, err)
			}
		})
	}
}

func TestNewFactory(t *testing.T) {
	if factory := NewFactory(); factory == nil {
		t.Fatal("NewFactory returned nil")
	}
}

var errOpenMapping = errors.New("open mapping")

// fakeProcess returns an error to show that Attach did not reuse a link.
type fakeProcess struct {
	process.Process
	pid libpf.PID
}

func (f *fakeProcess) PID() libpf.PID { return f.pid }

func (f *fakeProcess) OpenMappingFile(*process.RawMapping) (fs.File, error) {
	return nil, errOpenMapping
}

type fakeLink struct {
	link.Link
	closed int
}

func (f *fakeLink) Close() error {
	f.closed++
	return nil
}

func TestAttachSharesLinkPerFile(t *testing.T) {
	const pid = libpf.PID(123)
	lnk := &fakeLink{}
	p := &probe{
		target: "/usr/lib/libc.so.6",
		symbol: "malloc",
		links: map[libpf.PID]map[util.OnDiskFileIdentifier]link.Link{
			pid: {{DeviceID: 1, InodeNum: 2}: lnk},
		},
	}
	attach := func(pid libpf.PID, inode uint64) error {
		_, err := p.Attach(&fakeProcess{pid: pid}, &process.RawMapping{
			Vaddr:  0x2000,
			Device: 1,
			Inode:  inode,
			Path:   "/usr/lib/libc.so.6",
		}, libpf.FileID{}, nil)
		return err
	}

	require.NoError(t, attach(pid, 2))
	require.ErrorIs(t, attach(pid, 3), errOpenMapping)
	require.ErrorIs(t, attach(pid+1, 2), errOpenMapping)

	// A reused PID needs a new link.
	p.Detach(pid)
	require.Equal(t, 1, lnk.closed)
	require.ErrorIs(t, attach(pid, 2), errOpenMapping)

	require.NoError(t, p.Unload())
	require.NoError(t, attach(pid, 2))
}

func TestAttachSkipsNonMatchingMapping(t *testing.T) {
	p := &probe{target: "/usr/lib/libc.so.6"}
	attached, err := p.Attach(nil, &process.RawMapping{Path: "/usr/lib/libm.so.6"},
		libpf.FileID{}, nil)
	if err != nil {
		t.Fatalf("Attach returned unexpected error: %v", err)
	}
	if attached {
		t.Fatal("Attach returned attached=true for non-matching mapping")
	}
}
