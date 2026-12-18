// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A pointer in initialized data. lld stores it as zero in a PIE and leaves
// the value in an R_*_RELATIVE relocation.
const char target[] = "relocated";
const char *const relocated_ptr = target;

int main(void) {
	return relocated_ptr[0] == 'r' ? 0 : 1;
}
