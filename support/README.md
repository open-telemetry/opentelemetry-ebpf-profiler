This directory is intended for non-Go support functionality. For example, the
eBPF code and supporting Python scripts for bytecode offsets to line number
translation.

## Testing on CI kernels

From the repository root, run the QEMU integration tests on a specific kernel:

```sh
make integration-tests TARGET_ARCH=amd64 KERNEL_VERSIONS=5.10.217
```

To run on every kernel in the CI matrix for an architecture:

```sh
make integration-tests TARGET_ARCH=amd64
make integration-tests TARGET_ARCH=arm64
```

`TARGET_ARCH` defaults to the host architecture. If `KERNEL_VERSIONS` is omitted,
the target reads kernel versions from `.github/workflows/unit-test-on-pull-request.yml`.
To select several kernels, use `KERNEL_VERSIONS="5.10.217 6.12.16"`. The target
builds the test binaries and initramfs once, runs every selected kernel, and
fails if any kernel fails, with a summary of the failed kernels.

`run-tests.sh` always reads test binaries from the repository's `support/`
directory, regardless of the working directory, and accepts one or more kernel
versions as arguments. It defaults to the Linux host's
architecture; set `QEMU_ARCH=x86_64` or `QEMU_ARCH=aarch64` to override it.

By default `run-tests.sh` generates a fresh initramfs with
`support/gen-initramfs.sh`, which needs either a preinstalled `bluebox` or
the Go toolchain. Pass
`--initramfs support/initramfs-<arch>.cpio` as the first argument to instead
reuse a prebuilt image, validated against its sibling `.manifest`; the arch
suffix keeps a build for the other architecture from being picked up.
`make integration-tests` passes the image it just built automatically, as
does CI.

Missing images are downloaded from `ghcr.io/cilium/ci-kernels` into
`ci-kernels/<arch>/<version>/vmlinuz` at the repository root. Cached images are
never refreshed. Tags such as `6.16` move to newer patch releases, so delete the
cached image to match CI.

Run `make host-integration-tests` separately for the process context and TLS
tests, which need shared libraries unavailable in the QEMU initramfs.

## Requirements
Linux with the project build dependencies, QEMU for the target architecture,
and Docker for downloading kernels. On Debian or Ubuntu:

```sh
sudo apt-get install qemu-system-x86 qemu-system-arm ipxe-qemu
```

Cross compilation needs the target architecture's C compiler. `run-tests.sh`
uses `sudo` when `/dev/kvm` is inaccessible. Without KVM, QEMU is much slower.

## Stress Testing System Analysis
Under multi-threaded TCG with several vCPUs, a freshly attached system
analysis probe occasionally never fires, and the tracer reattaches it.
`TestSystemAnalysisStress` attaches `read_task_struct` and issues a request,
thousands of times. It needs an arm64 guest without KVM: an arm64 host without
`/dev/kvm`, or another host with `QEMU_ARCH=aarch64`.

```sh
CGO_ENABLED=0 GOARCH=arm64 go test -ldflags='-extldflags=-static' -trimpath -c \
  -tags osusergo,netgo,static_build,integration \
  -o ./support/tracer.test ./tracer
./support/stress-system-analysis.sh 6.16 12000
```

12000 requests take about 6 minutes. The test logs each request that needed
reattaching, and fails only if one stays unhandled after all reattaches.
`QEMU_SMP` and `QEMU_EXTRA_ARGS` set up control runs where the issue does not
show up, such as `QEMU_SMP=1` or
`QEMU_SMP=4 QEMU_EXTRA_ARGS="-accel tcg,thread=single"`.

## Test a Custom Kernel Image
Kernel images can be built with [cilium/ci-kernels](https://github.com/cilium/ci-kernels).
Place the image at `$KERN_DIR/<version>/vmlinuz` and pass its version to
`run-tests.sh`. `KERN_DIR` replaces `ci-kernels/<arch>`, so use one directory
per architecture.
```
$ KERN_DIR=my-other-kernels/ ./support/run-tests.sh 5.4.276
```

 ## Manually Debugging a Custom Kernel Image
1. Compile eBPF and Go code
```
$ make ebpf
$ cd support
$ go test -c -tags integration ./...
```
2. Get [virtme](https://git.kernel.org/pub/scm/utils/kernel/virtme/virtme.git/) to run the environment
```
$ tmp_virtme="$(mktemp -d --suffix=-virtme)"
$ git clone -q https://git.kernel.org/pub/scm/utils/kernel/virtme/virtme.git "${tmp_virtme}"
```
3. Start the virtual environment for debugging with gdb:
```
$ ${tmp_virtme}/virtme-run --kimg  ci-kernels/linux-5.4.276.bz \
    --memory 4096M \
    --pwd \
    --script-sh "mount -t bpf bpf /sys/fs/bpf ; ./support.test -test.v" \
    --qemu-opts -append nokaslr -s
```
4. Start gdb in a second shell:
```
$ cd support
$ gdb
# Attach gdb to the running qemu process in the same directory:
(gdb) target remote localhost:1234
# Load source code:
(gdb) directory ./ci-kernels/_build/linux-5.4.276
# Load symbols for debugging:
(gdb) sym ./ci-kernels/_build/linux-5.4.276/vmlinux
# Set breakpoint at entry of eBPF verifier:
(gdb) break do_check
Breakpoint 1 at 0xffffffff81184460: file kernel/bpf/verifier.c, line 4105.
```
