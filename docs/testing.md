# Development verification and remaining gates

These commands exercise existing internal packages. They do not start a relay or
perform network/hardware tests. See [README](../README.md) for toolchain status.
Use an already installed toolchain; GVM is optional and no token, personal-brain,
Keychain or operational configuration is required.

## M5 owner-confirmed Raspberry Pi validation

Evidence for v0.1.0 (2026-12-11): the maintainer reports target validation of
v0.1.0-rc.2, commit `e0378abba85125a739bfaccc4459acd74a9b23ee`; v0.1.0 changes
documentation only. Hardware was a Raspberry Pi 4 Model B Rev 1.4 running
Debian 13.8 ARM64. These are maintainer-reported observations; they were not
re-executed or independently re-collected during documentation verification.

| Maintainer-reported check | Observed result |
|---|---|
| LG ThinQ | Cross-VLAN discovery/control, standby power-on, power-off, volume and pointer worked; same-VLAN operation also worked |
| Continuous operation | About 13 h 18 min, average CPU 0.5%, RSS 40356 KiB (about 39.4 MiB), no automatic restarts during that interval |
| Complete reboot | Guard completed before protected VLAN activation; interfaces and relay started automatically; ThinQ worked afterwards |
| Intentional SIGKILL | systemd restarted the daemon after about five seconds; ThinQ worked after restart |
| Device VLAN removal | Topology detection exited 1; guard persisted; management interface/default route unaffected; documented manual unit recovery restored both VLAN addresses and ThinQ |
| Existing services | Remote Tailscale access, Jellyfin video playback and Docker application functionality confirmed |
| Identity/hardening | Dedicated non-root identity; all five capability sets only CAP_NET_BIND_SERVICE (0x400); NoNewPrivs=1, Seccomp=2, no file capabilities; systemd security exposure score 3.0 OK |
| Sockets and files | Five expected UDP sockets; executable 0755 root:root; config directory 0750 root:cerbix-relay, config 0640 root:cerbix-relay, guard 0644 root:root |

One limited shutdown interval reported no transport rejection, failed,
indeterminate or not-sent outcomes and zero receive-queue drops, with one
completed wake sequence. Denials are expected for excluded traffic; the owner
also observed two pending-capacity denials without an associated functional
failure. These observations neither prove absence of all drops nor establish
throughput, worst-case resource use, long-term reliability or security certification.

RC1's response failure was reproduced at SERVER validation before LOCATION or
pending correlation. RC2 accepts only three observed legacy declarations under
explicit `lg-thinq`; the maintainer separately added observed ports to the private
LOCATION allowlist. Public fixtures are synthetic, preserve CRLF and contain no
real device identifiers. This does not validate every optional vendor NOTIFY,
DIAL variant or real concatenated-response framing.

ThinQ intermittently displayed an incorrect Wi-Fi network name and temporarily
reported the TV offline on its own VLAN; the cause was not established and
operation recovered. The relay is not assigned causality from that observation.

### Automated verification for v0.1.0

On macOS ARM64, Go 1.27.4: gofmt verification, `go vet ./...`, `go test ./...`
and `go test -race ./...` passed. `go test ./...` also passed with Go 1.26.0.
A development executable cross-built for Linux ARM64; it was not run on the Pi
during that verification. POSIX deployment scripts passed `sh -n`, and the documentation
diff passed whitespace checks. No new timed fuzz or historical integration
campaign was run. Build the first stable distribution from the approved clean
commit, verify it, then associate its tag with that exact revision. Published
releases can be reproduced from the clean tagged checkout; see
[deployment](deployment.md#release-distributions-and-upgrading-from-v010-rc2).

### Remaining scope

The maintainer-reported cases above do not establish exhaustive load/flood behavior,
all interface/address replacement races, all boot/shutdown timings, every
Tailscale mode (subnet router/exit node), all host services or all LG models.
No continuous firewall integrity monitoring is provided. Manual recovery after
interface loss is an accepted operational limitation. Historical laboratory
results below retain their original scope; their then-pending hardware status
is superseded only for the maintainer-reported cases above.

## Local commands

```sh
gofmt -l cmd internal
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go test -count=1 -coverprofile=/tmp/cerbix-relay-coverage.out ./...
go tool cover -func=/tmp/cerbix-relay-coverage.out
```

For reproducible offline use set GOTOOLCHAIN=local, GOPROXY=off and GOSUMDB=off;
these settings do not install a missing toolchain. Race detection depends on
host/toolchain support. Keep generated binaries and profiles outside public files.

List fuzz targets in *_fuzz_test.go; run one target at a time, for example:

```sh
go test -run='^$' -fuzz='^FuzzParseDatagramFixed$' -fuzztime=60s -parallel=2 ./internal/ssdp
go test -run='^$' -fuzz='^FuzzDecode$' -fuzztime=60s -parallel=2 ./internal/config
go test -run='^$' -fuzz='^FuzzFeasibleAndNegative$' -fuzztime=60s -parallel=2 ./internal/preflight
go test -run='^$' -bench=. -benchmem -benchtime=1s ./internal/preflight
```

Normal go test runs fuzz seeds, not a timed fuzz campaign. A successful campaign
is evidence for the explored inputs only. Preserve/review discovered failures;
never remove seeds or weaken assertions merely to obtain PASS.

Cross-compile test binaries separately; these commands **do not execute Linux tests**:

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o /tmp/cerbix-wol-linux-arm64.test ./internal/wol
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o /tmp/cerbix-config-linux-arm64.test ./internal/config
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o /tmp/cerbix-ssdp-linux-arm64.test ./internal/ssdp
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o /tmp/cerbix-preflight-linux-arm64.test ./internal/preflight
```

## Historical M1 evidence and limitations

Go 1.26.0, the declared minimum, and Go 1.27.4, the ordinary development
toolchain, pass build, vet, unit tests, race detection and coverage for the four
current pure packages on macOS ARM64. Combined statement coverage is 98.1% with
each toolchain. All 13 fuzz targets pass short 10-second compatibility smoke
campaigns with Go 1.26.0; previous extended fuzz campaigns and allocation
benchmarks refer to Go 1.27.4. Smoke campaigns are not exhaustive validation.
Eight Linux ARM64 test binaries (four packages with each toolchain) have been
cross-compiled; none was executed on Linux ARM64 or Raspberry Pi. No operational
relay or new hardware/network interoperability has been validated. Future
implementations must repeat the minimum-version compatibility checks.
Coverage figures are generated from the current revision, not a permanent public
contract or proof of correctness; use the commands above rather than stale totals.

Tests cover exact WoL byte formats, strict JSON keys/Unicode/read boundaries,
syntactic SSDP framing/atomicity, semantic matrix and target/URL boundaries,
owned snapshots/accessors, deterministic sanitized errors and concurrency of
independent values. Cross-package tests compare explicit config/SSDP ceilings
against independent literals. Preflight tests include exact B/H/L boundaries,
joint endpoint/revision enumeration, device isolation, fail-closed internal
invariants and maximum synthetic configurations within the JSON byte ceiling.

Oracles combine literal expectations, independent wire counting, constructive
positive/negative cases and previously reviewed parser/semantic APIs. Some
shared contract logic remains; fuzz generators do not exhaust every combination.
Profiling distinguishes cumulative allocations, retained records and heap/RSS;
no performance threshold or Raspberry Pi throughput guarantee is established.

## Linux transport tests (M3.1)

`internal/transport` portable tests run on every platform. Kernel tests in
`transport_linux_test.go` run on Linux. Namespace tests also require
`CERBIX_TRANSPORT_NETTEST=1` and must run only in a disposable network namespace
prepared by `internal/transport/testdata/netns.sh`, which creates veth pairs with
documentation addresses. It then runs the destructive topology test
(`CERBIX_TRANSPORT_TOPOLOGY=1`) and the link-down test
(`CERBIX_TRANSPORT_LINKDOWN=1`) as separate steps. One way to run them, after
cross-compiling the test binary to the host's Linux architecture with
`go test -c` and `GOOS=linux CGO_ENABLED=0`:

```sh
docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD":/src:ro -v /path/to/bin:/t:ro -w /src/internal/transport \
  alpine:3 sh /src/internal/transport/testdata/netns.sh /t/transport.test
```

That evidence is Linux kernel execution in a container, not a Raspberry Pi, a
real VLAN or a device test. The race detector cannot run on a cross-compiled
`CGO_ENABLED=0` binary; the portable transport tests run with `-race` on macOS.

## Linux runtime tests (M3.2)

`internal/relay` portable tests use a fake clock, fake sockets and the real
Coordinator. The end-to-end test in `relay_linux_test.go` requires
`CERBIX_RELAY_NETTEST=1`. It runs `Run` with real sockets inside the disposable
namespace prepared by `internal/relay/testdata/netns.sh`. It exercises the
Search→Response, Notify and Wake paths, checks that unauthorized traffic
produces no egress, and verifies shutdown without descriptor or goroutine leaks:

```sh
docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD":/src:ro -v /path/to/bin:/t:ro -w /src/internal/relay \
  alpine:3 sh /src/internal/relay/testdata/netns.sh /t/relay.test
```

The same limits as for M3.1 apply: container kernel execution, not Raspberry Pi,
real VLAN or device evidence.

## Executable smoke tests (M3.3)

`cmd/cerbix-relay` unit tests cover arguments, configuration errors, checks,
exit codes, cancellation and safe diagnostics. They run on every platform.
`cmd/cerbix-relay/testdata/smoke.sh` exercises the real Linux binary in a
disposable container without network privileges. It covers help, version,
valid, inert and invalid checks, argument errors, inert execution stopped by
SIGTERM/SIGINT, and active startup failing on absent synthetic interfaces:

```sh
docker run --rm --network none -v "$PWD":/src:ro -v /path/to/bin:/t:ro \
  alpine:3 sh /src/cmd/cerbix-relay/testdata/smoke.sh /t/cerbix-relay /src/configs
```

## Executable integration and load (M3.4)

`cmd/cerbix-relay/exec_linux_test.go` starts the real Linux binary named by
`CERBIX_RELAY_BIN` as a separate process. It runs inside the disposable
namespace prepared by `cmd/cerbix-relay/testdata/exec-netns.sh`, which uses the
same veth layout as M3.1/M3.2, documentation addresses only, and the gate
`CERBIX_RELAY_EXECTEST=1`. The test observes the binary only through frames
captured on the veth peers, its exit code, stderr and `/proc`:

```sh
docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  [--sysctl net.ipv4.ip_unprivileged_port_start=1024] \
  -v "$PWD":/src:ro -v /path/to/bin:/t:ro -w /src/cmd/cerbix-relay alpine:3 \
  sh testdata/exec-netns.sh /t/cmd.test /t/cerbix-relay 'TestExec(Integration|Lifecycle|Privileges)'
```

- **Integration** (`TestExecIntegration`) covers:
  - Search and matching Response: egress source/destination, port, interface and multicast TTL 2;
  - one concatenated two-message Response fanned out to two subscribers;
  - LOCATION host/port policy;
  - Notify and duplicate suppression;
  - Standard and ThinQ Wake, converted to canonical 102-byte frames with the configured count and spacing;
  - unauthorized ST, source, device, MAC and Response without pending Search;
  - malformed and oversized datagrams;
  - wrong-side traffic, with no egress or leakage on either side;
  - `FailedSend` (ENETUNREACH) on a link taken down, without stopping the relay;
  - an orderly SIGTERM with a counters summary;
  - no unreconciled registry records;
  - no peer identifiers or payload text in logs.
- **Lifecycle** (`TestExecLifecycle`) covers:
  - idle SIGTERM/SIGINT;
  - SIGTERM during traffic;
  - cancellation of a pending Search and of a Wake sequence (remaining frames never sent);
  - startup failure on a port already in use (exit 1);
  - socket release with three consecutive restarts.

  `TestExecNonlocalBind` (`--sysctl net.ipv4.ip_nonlocal_bind=1`) checks the fail-closed startup refusal.
- **Interface removal.** `TestExecRuntimeInterfaceRemoval` (destructive, `CERBIX_RELAY_DESTRUCTIVE=1`, run alone). In M3.4 the relay kept running after the device interface was deleted. Since M4.2 (F2) it must exit 1 within 3 s, and a restart must fail while the interface is missing. The link-down subtest of `TestExecIntegration` likewise expects exit 1 with "interface topology changed" after the failed send is recorded.
- **Privileges** (`TestExecPrivileges`). The harness is root with NET_ADMIN/NET_RAW. The relay runs as uid 65534, with no capabilities or with only an ambient `CAP_NET_BIND_SERVICE`, and `/proc/<pid>/status` is checked. Results in the container:
  - check-config and SSDP-only operation work with no capabilities;
  - full operation works with `ip_unprivileged_port_start=0`;
  - with 1024, the port 9 bind fails with exit 1;
  - with 1024 and only `CAP_NET_BIND_SERVICE`, full operation works.

`exec_load_linux_test.go` (`CERBIX_RELAY_LOADTEST=1`) is a 10-second synthetic measurement, not a throughput requirement. The workload is:
- valid Searches rotating over 40 sources, with every relayed Search answered by the synthetic device;
- one Wake every 1.5 s, alternating two devices;
- a 12,000-datagram invalid/unauthorized burst;
- SIGTERM under load.

It reports CPU, RSS, descriptors, Wake latency and shutdown latency.

**Known limitation measured in M3.4 (Docker Desktop on Apple silicon, not Raspberry Pi; historical, remediated by M3.4-F and M3.4-F2 below).** The Coordinator's cleanup sweeps are proportional to configured capacity (`limits.pending_total` and the Response slabs derived from it), not to occupancy. The maintainer drains them synchronously at a fixed Tick. While draining, it reads no ingress, and the kernel drops datagrams, Wake included. With the default limits:
- about 1 valid Search/s already costs about a third of a core;
- 5 Search/s saturates a core and most Wakes are lost.

With `pending_total` 64, the same workload stays well below one core, but Wakes are still not fully reliable at higher rates. No unauthorized egress, descriptor growth or unreconciled record was observed. The executable gate results are in the M3.4 report; they are not production evidence.

**M3.4-F remediation (same harness, container and toolchain; not Raspberry Pi).** Clock movement now re-arms cleanup only when it reaches a live deadline (subscriber, physical, Response batch, delivery ticket, Notify reservation or history). Response association passes visit only the associated prefix of live rows (`assocEnd`, set at admission), and endpoint passes visit only the compacted endpoints. Deterministic work-count tests at `pending_total` 1024 and `ssdp_queue` 128 (`internal/service/cleanup_work_test.go`) assert that clock moves without a reached deadline cost no cleanup steps, and bound per-event work by occupancy. One live batch now costs 53,776 steps per event (previously 4,243,968). Measured with default limits, the earlier figure first:
- idle: 0.8% → 0.6% CPU;
- about 1 Search/s: 36% → 2%;
- about 5 Search/s: 97% → 12%, with 50 of 50 Searches relayed;
- about 40 Search/s: 100% → 62%, with about 193 relayed instead of 18.

Remaining measured limits after M3.4-F (historical; the first two are addressed by M3.4-F2, the third by the quiescent descriptor check):
- Each dirty event still runs the full cleanup allowance, which includes fixed terms in the Response slab and queue sizes.
- Wake is not reliable under SSDP load. Wake egress shares the per-device and global Response output buckets, so Response fanout of the same device can deny it. A full shared registry (`ssdp_queue`) terminates a due Wake sequence. With the fix, 5/7 Wakes sent frames at 5 Search/s and 2/7 at 40 Search/s.
- The load harness may observe the transient per-datagram origin-probe socket as an extra descriptor.

**M3.4-F2 (accepted, [ADR-0010](adr/ADR-0010-cleanup-convergence-wake-isolation.md); same harness binary, container and Go 1.27.4 for both executables; Docker Desktop on Apple silicon, not Raspberry Pi).** Cleanup now stops at a verified fixed point. `internal/service/cleanup_convergence_test.go` compares it against the full-allowance reference model: the observable state is identical after every drain, and work is 3.3× lower over 12 seeds. A confirming drain costs at most two passes (7,555 sparse / 11,213 dense steps, against 53,776 / 83,040 allowance). Wake has a dedicated output budget and protected `ssdp_queue` slots (`wake_isolation_test.go`).

The load harness now checks descriptors at a quiescent point. Injection is paused, and the descriptor set (fd and target) must be stable and equal to the pre-load baseline. A transient origin-probe socket is therefore not counted as a leak. The harness can also omit the burst (`CERBIX_RELAY_LOAD_NOBURST=1`) and saturate SSDP (`CERBIX_RELAY_LOAD_SSDP_BUDGET_MIN=1`, `CERBIX_RELAY_LOAD_SSDP_QUEUE=n`).

Results at `pending_total` 1024, mean of three runs where repeated, before → after:
- CPU:
  - idle: 0.6% → 0.7%;
  - about 1 Search/s: 2.2% → 1.4%;
  - about 5 Search/s: 11.9% → 5.0%;
  - about 40 Search/s: 61.8% → 24.9% with the burst, 45.5% → 21.1% without it.
- Cleanup primitives per 10 s run (instrumented diagnostic copies):
  - about 1 Search/s: 3.79 M → 1.21 M;
  - about 5 Search/s: 41.2 M → 11.2 M;
  - about 40 Search/s: 309 M → 69.4 M.
- Complete Wake sequences of 7 eligible (the eighth is cancelled by the SIGTERM under load):
  - about 5 Search/s: 5 → 7;
  - about 40 Search/s: 1 → 7;
  - with `responses_global` 1/1: 0 → 7;
  - with `ssdp_queue` 3: 0 → 7.
- Descriptors: 13 → 13 at quiescence in every run.

Remaining measured limits:
- CPU still grows with the event rate, because each dirty event still costs up to two passes.
- At about 40 Search/s, about 4% fewer Searches were relayed (187 vs 195). Client Responses were unchanged.
- The kernel drops most of the 12,000-datagram burst in both versions (F3; counted since M4.2).

## systemd unit (M4.1)

The example unit in `deploy/systemd/` was run in a disposable Docker Desktop
Linux ARM64 container (Debian trixie, systemd 257, privileged, `--network none`,
`ip_unprivileged_port_start=1024`), with synthetic veth pairs and peer network
namespaces using documentation addresses. Results and the exact layout are in
[deployment](deployment.md#verification-status-m41). In summary:
`systemd-analyze verify` passes; full SSDP and Wake work with only
`CAP_NET_BIND_SERVICE`; without it the port 9 bind fails with exit 1; invalid
configuration, missing address, stop and bounded restarts behave as documented.
This M4.1 result is container evidence. Later maintainer-reported target checks are
listed in the M5 section above.

## Firewall guard, interface lifecycle and UDP observability (M4.2)

Deterministic tests, run on macOS with Go 1.27.4 and Go 1.26.0 (`go build`,
`go vet`, `go test ./...`; `-race` for `internal/transport`, `internal/relay`,
`internal/nftguard` and `cmd/cerbix-relay`) and vetted for linux/arm64:

- `internal/nftguard`: golden file `deploy/nftables/cerbix-relay.nft`, shape
  (no flush, no other `delete`, no drop policy), rules following the topology,
  digest and rejections; `cmd/cerbix-relay` `TestPrintNftables` (flags, exit
  codes, no output on rejection).
- `internal/transport`: `TestParseControlRxqOvfl` (order, duplicates, lengths,
  levels), `TestDropCounterWraparound` (uint32 wrap) and `TestReceiveKernelDrops`
  (counted on rejected datagrams with intact control data, never on truncated or
  malformed control data).
- `internal/relay` (`lifecycle_test.go`): periodic topology check through an
  injected ticker channel, the errno-triggered check after the outcome is
  recorded, per-role drop aggregation and its bounds.

Linux ARM64 kernel tests in disposable Alpine network namespaces, with both
toolchains, using the harnesses described above:

- `TestLinuxNamespaceKernelDrops`: a burst of 4,000 datagrams to a socket that is
  not read; the `SO_RXQ_OVFL` total equalled the `/proc/net/udp` drop count
  (3,763 dropped, 237 received in one run).
- `TestLinuxNamespaceTopologyChange`: address removal, address change, link
  down, interface removal and replacement are each reported by `CheckTopology`;
  the restored state passes. `TestLinuxNamespaceZAttemptedFailure` downs the
  link after opening and checks `CheckTopology` and a refused `Open`.
- Relay end-to-end, `TestExec(Integration|Lifecycle|Privileges)`, the removal test
  (exit 1 about 1.0 s after removal) and the smoke script pass.

systemd, nftables and NetworkManager tests ran in a disposable Debian trixie
ARM64 container (privileged, `--network none`, systemd 257, nftables 1.1.3,
NetworkManager 1.52.1 managing synthetic VLANs on a veth parent, udev inactive),
with peer namespaces and documentation addresses. They covered guard load,
atomic reload and rejected reloads, unrelated tables, dependency failures,
ordering, enforcement, stop/crash/restart persistence, readiness gating,
partial activation, runtime removal/replacement/address loss and a kernel drop
flood through the real unit. Results:
[deployment](deployment.md#verification-status-m42). Not covered: reboot,
udev-driven boot ordering, the Raspberry Pi and a non-privileged environment.
No M3 load or fuzz campaign was repeated.

## Distribution, installation, upgrade and rollback (M4.3)

M4.3 adds no Go code, so no Go unit, race, load or fuzz suite was re-run for it.
The procedures were exercised end to end:

- `deploy/build-dist.sh` builds the distribution on macOS. Two builds of the
  same commit produced byte-identical executables.
- The archives were then used on a disposable Debian trixie ARM64 systemd
  container, with the same image and synthetic topology approach as M4.2.
- A simulated PoC deployment was used for migration: an old guard with a
  table-deleting `ExecStop`, manual profiles, a root relay and unrelated tables.
- A background monitor checked, about every 26 ms, that no protected VLAN was
  up without a guard table.

Scenarios: fresh installation, ownership and modes, configuration and guard
validation, explicit activation, functional SSDP and Wake, upgrade, failed
upgrades, rollback, uninstall, reinstall, migration and return to the PoC.
Results are in [deployment](deployment.md#verification-status-m43). The harness
is test-only and not part of the repository. It is not Raspberry Pi evidence:
later target observations are listed separately in the M5 section above.

## Further verification

Keep deterministic lifecycle/parser regression tests and rerun target checks when
runtime code, host/kernel configuration or supported devices change. Extended
flood/saturation testing, additional platform/vendor coverage and representative
real concatenated-response framing remain outside the limited M5 evidence.
Historical container tests do not become Raspberry Pi evidence retroactively.
