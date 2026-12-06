# Development verification and remaining gates

These commands exercise existing internal packages. They do not start a relay or
perform network/hardware tests. See [README](../README.md) for toolchain status.
Use an already installed toolchain; GVM is optional and no token, personal-brain,
Keychain or operational configuration is required.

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

## Existing evidence and limitations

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
documentation addresses and takes one link down. One way to run them, after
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

Executable-level SSDP/WoL network integration is M3.4.

## Future verification

Stateful components need fake clocks, cancellation and bounded queues/timers.
Linux integration must verify metadata/interface binding, isolation, source and
destination selection, multicast/unicast/broadcast behavior and absence of
leakage. Authorization, egress treatment and correlation require explicit tests
before networking is enabled. Correlation's delayed-response ambiguity remains.
Deployment acceptance includes least privileges, firewall persistence, stop,
crash, reboot, interface activation, host service regressions and genuinely
remote Tailscale paths. LG ThinQ/DIAL real-device interoperability, representative
concatenation framing and Raspberry Pi trials remain unverified. These tests are
future work, not results of local codecs or cross-compilation.
