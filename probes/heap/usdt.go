// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package heap // import "go.opentelemetry.io/ebpf-profiler/probes/heap"

import (
	"fmt"

	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/usdt"
)

const (
	heapAllocArgumentCount = 3
	heapFreeArgumentCount  = 1
)

func parseAllocSpec(point usdt.AttachmentPoint) (support.USDTSpec, error) {
	return parseSpec(point, "alloc", heapAllocArgumentCount)
}

func parseFreeSpec(point usdt.AttachmentPoint) (support.USDTSpec, error) {
	return parseSpec(point, "free", heapFreeArgumentCount)
}

func parseSpec(point usdt.AttachmentPoint, name string, count uint8) (support.USDTSpec, error) {
	parsed, err := usdt.ParseArguments(point.Arguments, point.Machine)
	if err != nil {
		return support.USDTSpec{}, err
	}
	if parsed.ArgumentCount != count {
		return support.USDTSpec{}, fmt.Errorf("%s probe has %d arguments, want %d",
			name, parsed.ArgumentCount, count)
	}

	var spec support.USDTSpec
	for i := range count {
		arg := parsed.Arguments[i]
		if arg.Size() != 8 || arg.IsSigned() || arg.IsFloat() {
			return support.USDTSpec{}, fmt.Errorf(
				"%s argument %d must be an unsigned 8-byte integer", name, i)
		}
		var registerOffset uint16
		switch arg.Kind {
		case usdt.ArgumentConstant:
		case usdt.ArgumentRegister, usdt.ArgumentRegisterDereference:
			registerOffset, err = arg.Register.PTRegsOffset(point.Machine)
			if err != nil {
				return support.USDTSpec{}, fmt.Errorf("convert %s argument %d: %w", name, i, err)
			}
		default:
			return support.USDTSpec{}, fmt.Errorf(
				"convert %s argument %d: unsupported argument kind %d", name, i, arg.Kind)
		}
		spec.Arguments[i] = support.USDTArgumentSpec{
			Value_offset:    arg.ValueOffset,
			Register_offset: registerOffset,
			Kind:            uint8(arg.Kind),
		}
	}
	spec.Count = parsed.ArgumentCount
	return spec, nil
}
