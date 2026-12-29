# OpenTelemetry eBPF Profiler

This repository implements a whole-system, cross-language profiler for Linux via
eBPF.

## Core features and strengths

- Implements the [Alpha OTel Profiles signal](https://github.com/open-telemetry/opentelemetry-proto/pull/775)
- Very low CPU and memory overhead (1% CPU and 250MB memory are our upper limits
  in testing and the agent typically manages to stay way below that)
- Support for native C/C++ executables without the need for DWARF debug
  information (by leveraging `.eh_frame` data as described in
  [US11604718B1](https://patents.google.com/patent/US11604718B1/en?inventor=thomas+dullien&oq=thomas+dullien))
- Support profiling of system libraries **without frame pointers** and **without
  debug symbols on the host**.
- Support for mixed stacktraces between runtimes - stacktraces go from Kernel
  space through unmodified system libraries all the way into high-level
  languages.
- Support for native code (C/C++, Rust, Zig, Go, etc. without debug symbols on
  host)
- Support for a broad set of HLLs, like Hotspot JVM, Python, Ruby, PHP, Node.JS,
  V8, Perl, Erlang and .NET.
- 100% non-intrusive: there's no need to load agents or libraries into the
  processes that are being profiled.
- No need for any reconfiguration, instrumentation or restarts of HLL
  interpreters and VMs: the agent supports unwinding each of the supported
  languages in the default configuration.
- ARM64 support for all unwinders.
- Support for native `inline frames`, which provide insights into compiler
  optimizations and offer a higher precision of function call chains.

## Supported Linux kernel version

The current minimum requirement is Linux kernel version 5.10 or greater.

The minimum required Linux kernel version has increased with certain commits. Specifically:

- Commit [8047150e](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/commit/8047150e3f325f852874591356c69d0487b67d7c) was the last to support kernel version 5.4. Subsequent changes may require version 5.10 or greater.
- Commit [7ddc23ea](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/commit/7ddc23ea135a2e00fffc17850ab90534e9b63108) was the last to support kernel version 4.19. Subsequent changes may require version 5.4 or greater.

### Updating the supported Linux kernel version

The project maintains its minimum supported kernel version in line with the lowest kernel version currently provided by actively maintained major Linux distributions, which include Debian stable, Red Hat Enterprise Linux, Ubuntu LTS, Amazon Linux and SUSE Linux. The minimum requirement may be increased when all such distributions no longer ship a specific kernel version. This approach enables the codebase to utilize newer eBPF features and avoids the need to maintain compatibility shims for obsolete kernels.

It should be noted that certain distributions incorporate eBPF features from newer kernels into their supported versions. When this occurs, the distribution's stated kernel version does not accurately reflect its true eBPF capabilities and will not prevent us from increasing the minimum supported version. On such kernels, the `no-kernel-version-check` configuration option can be used to bypass the checks and allow the profiler to execute.

## Building

The profiler is integrated into the [OTel Collector](https://opentelemetry.io/docs/collector/) as a receiver.
The [supported distribution](https://github.com/open-telemetry/opentelemetry-collector-releases/tree/main/distributions/otelcol-ebpf-profiler) is the recommended way to deploy it.

For development, testing and debugging, a local `otelcol-ebpf-profiler` binary can be built from this repository. This binary is not supported for production use.

### Platform Requirements
The profiler can be built with the provided make targets. Docker is required for containerized builds, and both amd64 and arm64 architectures are supported.

For **Linux**, the following steps apply:
1. Build for your current machine's architecture:
    ```sh
    make agent
    ```
2. To cross-compile for a different architecture (e.g. arm64):
    ```sh
    make agent TARGET_ARCH=arm64
    ```

The resulting binary will be named `otelcol-ebpf-profiler` in the current directory.

### Other OSes
Since the profiler is Linux-only, macOS and Windows users need to set up a Linux VM to build and run it. Use the same make targets above after the Linux environment is configured in the VM.

### Building without Docker
You can build without Docker by directly installing the dependencies listed in the Dockerfile. Once dependencies are set up, run:
```sh
make
```
or to build for a specific architecture (e.g. arm64):
```sh
make otelcol-ebpf-profiler TARGET_ARCH=arm64
```

See [local.example.yaml](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/main/cmd/otelcol-ebpf-profiler/local.example.yaml) for an example configuration.

## Running

```sh
sudo ./otelcol-ebpf-profiler --feature-gates=+service.profilesSupport --config cmd/otelcol-ebpf-profiler/local.example.yaml
```

The agent comes with a functional but work-in-progress / evolving implementation
of the recently released Alpha OTel Profiles [signal](https://github.com/open-telemetry/opentelemetry-proto/pull/775).

The agent loads the eBPF program and its maps, starts unwinding and reports
captured traces to the backend.

### Settings some hosts need

- **`kernel.kptr_restrict=2`** hides kernel addresses from every process, including
  privileged ones, and the profiler stops with `unable to read kallsyms addresses`. Set it
  to `1`, which shows them only to processes with `CAP_SYSLOG`.
- **Nested PID namespace**: if the profiler does not run in the host's initial PID
  namespace, it stops with `system analysis request was not handled`. Set
  `pid_namespace_translation_mode: auto` in the receiver's configuration. Only processes
  visible in the profiler's PID namespace are then profiled.

New [Talos Linux](https://www.talos.dev/) 1.14 clusters need both: Talos sets
`kernel.kptr_restrict=2`, and its workload isolation, on by default there, runs pods in a
nested PID namespace, even with `hostPID: true`.

## Open Source Backends

As the OTel Profiles signal is still in development, mature production-ready
backends have yet to emerge. The following open source projects can be used as backends:

- [devfiler](https://github.com/elastic/devfiler) — to speed up development and
  experimentation, Elastic has open-sourced a desktop application that
  reimplements the backend (collection, data storage, symbolization and UI)
  portion of the eBPF profiler. Note that devfiler is not a real production
  backend and should not be used as such. It is solely aimed at testing,
  experimentation and development, and it is no longer actively maintained.
- [Pyroscope](https://github.com/grafana/pyroscope) — an open source continuous
  profiling database that natively supports ingesting OTel profiling data.
- [eprofiler-tui](https://github.com/rogercoll/eprofiler-tui) — a terminal UI
  that receives OTel profiles and renders them as flame graphs.
- [firepit](https://github.com/florianl/firepit) — a lightweight OTel profiles
  receiver with non-persistent storage and multiple visualizations.

## Contributing

We welcome contributions of all kinds: bug reports, feature requests,
documentation improvements and code. Everyone is welcome to open issues and
send pull requests.

Before contributing, please read the [contributing
guidelines](CONTRIBUTING.md). They cover the development prerequisites, how to
build and test your changes, the pull request workflow, and how PRs get
reviewed and merged.

To understand how this project works and learn more about profiling, check out
[Profiling internals](doc/internals.md).

New probes are covered by the [probe guidelines](probes/README.md), which also
list probes maintained outside this repository.

This project is developed by the OpenTelemetry Profiling SIG, which meets
regularly. See the OpenTelemetry
[community repository](https://github.com/open-telemetry/community) for the
meeting schedule, and join us in the
[#otel-profiles](https://cloud-native.slack.com/archives/C03J794L0BV) channel
on the [CNCF Slack](https://slack.cncf.io/) for discussions and questions.

### Maintainers

- [Felix Geisendörfer](https://github.com/felixge), Datadog
- [Christos Kalkanis](https://github.com/christos68k), Elastic
- [Timo Teräs](https://github.com/fabled)

For more information about the maintainer role, see the
[community repository](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md#maintainer).

### Approvers

- [Roger Coll](https://github.com/rogercoll), Grafana Labs
- [Florian Lehner](https://github.com/florianl), Datadog
- [Martin Levesque](https://github.com/wehzzz), Datadog
- [Tim Rühsen](https://github.com/rockdaboot)
- [Nicolas Savoire](https://github.com/nsavoire), Datadog

For more information about the approver role, see the
[community repository](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md#approver).

### Emeritus

- [Damien Mathieu](https://github.com/dmathieu), Approver
- [Dmitry Filimonov](https://github.com/petethepig), Maintainer
- [Joel Höner](https://github.com/athre0z), Approver

For more information about the emeritus role, see the
[community repository](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md#emeritus-maintainerapprovertriager).

### Become an Approver or a Maintainer

See the [community membership document in OpenTelemetry community
repo](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md).

## Legal

### Licensing Information

This project is licensed under the Apache License 2.0 (Apache-2.0).
[Apache License 2.0](LICENSE)

The eBPF source code is licensed under the GPL 2.0 license.
[GPL 2.0](support/ebpf/LICENSE)

## Licenses of dependencies

To display a summary of the dependencies' licenses:
```sh
make legal
```
