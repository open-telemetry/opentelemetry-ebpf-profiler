//go:build arm64 && integration_ebpf

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support // import "go.opentelemetry.io/ebpf-profiler/support"

import (
	_ "embed"
)

// Tracer blob with the integration test programs; built by `make ebpf-integration-test`.
//
//go:embed ebpf/tracer_integration.ebpf.arm64
var tracerData []byte
