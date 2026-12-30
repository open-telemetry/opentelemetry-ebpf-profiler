# Probes

A probe is an OTel Collector extension that triggers stack collection from an
eBPF program and reports the result through the profiler. It reuses the
unwinders, symbolization and OTLP export of the profiler and defines its own
sample type. See the [Probe API](https://pkg.go.dev/go.opentelemetry.io/ebpf-profiler/tracer#Probe)
for the interface.

Most probes are expected to live in their own repository. A probe built
against the public API in package `tracer` works the same in or out of tree,
and an out of tree probe does not depend on the review capacity of this
project.

## Process selection

The profiler samples every process on the host and has no option to select
which processes are profiled. Filtering in the profiler core was requested and
discussed several times ([#95], [#358], [#955], [#1009], [#1249], [#1956],
[#2036]): choosing which PID namespace or which definition of a container to
use is a long-lasting decision, every filter adds maintenance cost and attack
surface, and filtering at the reporter level doesn't avoid the unwinding and
symbolization that happen before it.

A probe can do the selection instead, without changes to the profiler:

1. `samples_per_second: 0` disables the profiler's frequency based sampling.
2. The probe opens the same perf event as the profiler on every CPU and checks
   the sampled task in eBPF before calling the collect trampoline. Unselected
   processes are neither unwound nor synchronized, so no interpreter is
   attached to them and no remote memory is read.
3. The probe decides what to select, e.g. from a collector
   [observer](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/observer)
   that reports cgroups, containers or pods, and updates its eBPF maps when
   they change.

```yaml
extensions:
  cgroup_observer:
  oncpu_selector:
    samples_per_second: 20
    observers: [cgroup_observer]
    include:
      - regexp: otel

receivers:
  profiling:
    samples_per_second: 0
    probes: [oncpu_selector]

service:
  extensions: [cgroup_observer, oncpu_selector]
```

Per-process views stay correct with a selection, while host-wide views (e.g.
% of host CPU) only cover the selected processes. Profiles don't say which
processes were left out.

[oncpu-selector-probe](https://github.com/rogercoll/ebpf-profiler-oncpu-selector-probe)
is an example probe that selects processes by cgroup v2 path, driven by a
cgroup observer.

The selection is not limited to CPU sampling: any probe can check the task in
eBPF before calling the collect trampoline, e.g. to collect off-CPU or
allocation stacks only for the selected processes.

[#95]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/95
[#358]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/358
[#955]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/955
[#1009]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1009
[#1249]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/1249
[#1956]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1956
[#2036]: https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/2036

## In-tree probes

Every probe in this repository is carried by the maintainers through every
change to the tracer. A probe is accepted only when that cost is justified.

- The data answers a question that many users of the profiler have. A probe
  tied to one application, library version or vendor belongs out of tree.
- The data cannot be produced with the generic `kprobe` or `uprobe` probes,
  and no existing probe can be extended to produce it.
- Sample types follow the OTel Profiles data model and reuse names and units
  already in use where they fit. When the probe samples, the reported values
  allow the full population to be estimated.
- The attach points are stable across the supported kernels and
  architectures. Tracepoints are preferred over kprobes where one exists.
- The cost per event is bounded. High frequency events are filtered or sampled
  in eBPF before stack unwinding, and the rate is configurable.
- Probe programs are part of the embedded eBPF ELF and must not raise the
  complexity or the size of the programs shared with the tracer.
- An approver or maintainer of this project sponsors the probe and agrees to
  review it.
- The author becomes a [code owner](../CONTRIBUTING.md#becoming-a-code-owner)
  of the probe in [CODEOWNERS](../.github/CODEOWNERS) and is responsible for
  it. A probe that loses its owners or stops working on supported kernels may
  be removed.

## Proposing a probe

Open an issue before code is written. This settles whether the probe belongs
in tree and is the place to find a sponsor. The issue names

- the code owners of the probe.
- similar probes, in or out of tree, and why neither they nor the generic
  probes cover the use case.
- the data the probe collects, the sample types it reports and who uses it.
- the configuration options of the probe.

Starting out of tree is a good way to prove the probe, and a probe with users
is easier to accept.

## Donating a probe

Once the issue is accepted, the probe goes through the normal review and may
need changes to match the conventions of this repository. The pull request adds

- the probe under `probes/<name>`, following the layout of the existing probes.
- a `README.md` for the probe that states its purpose, documents its
  configuration with an example and lists the sample types it reports.
- tests and CI coverage, as for any other change.
- an entry in [CODEOWNERS](../.github/CODEOWNERS) for the probe directory.

## External probes

Probes maintained outside this repository. Open a pull request to add yours.

| Probe | Description |
|-------|-------------|
| [memcache-probe](https://github.com/florianl/memcache-probe) | Stack traces at hardware cache events such as L1 data cache or last level cache misses. |
| [ebpf-profile-lockwait](https://github.com/ebpf-profiler-probes/ebpf-profile-lockwait) | Profiles which call sites wait on locks and for how long. |
| [oncpu-selector-probe](https://github.com/rogercoll/ebpf-profiler-oncpu-selector-probe) | CPU sampling limited to the processes of selected cgroups, an example of process selection with `samples_per_second: 0`. |
