# ADR-0007: Verification strategy

Status: Accepted; local/container evidence and maintainer-reported M5 target results are documented separately.
Date: 2026-12-01

## Context

Parser correctness, timing, isolation, and device compatibility need different
evidence. Local connectivity tests cannot substitute for remote-path testing.

## Decision

Plan unit tests, fake clocks, parser fuzzing, race detection where supported,
Linux integration/isolation tests, load tests, service regressions, LG ThinQ
end-to-end tests, remote-network Tailscale tests, stop/crash/reboot/persistence
tests, and Linux ARM64 cross-compilation.

## Consequences

Separate local tests, isolated Linux laboratory work, and authorized device
trials. Record environment, results, and limitations; do not describe future
tests as passed. Use synthetic public fixtures and independently verify
representative concatenated-response framing. Acceptance criteria are tracked
in the [functional specification](../functional-spec.md).

## M1 consolidation (2026-12-02)

The initial strategy remains binding. Unit tests, race detection, fuzz campaigns,
independent boundary/ownership checks and allocation benchmarks have run on the
four pure packages with Go 1.27.4 on macOS ARM64. Cross-package ceiling tests and
maximum-configuration tests now exist. No Linux ARM64 execution, Go 1.26 quality
gate or hardware/network interoperability is claimed.
[Testing](../testing.md) documents commands and evidence boundaries. Historical
coverage percentages are observations of their respective revisions, not a
permanent acceptance contract. Integration fake clocks, isolation/load tests,
service regressions, remote Tailscale, reboot/persistence and device trials remain
future work. No test threshold is invented by this documentation update.

## M1.5-C.2 compatibility verification (2026-12-02)

The earlier statement that the Go 1.26 quality gate was unverified is superseded
for the current four pure packages. Build, vet, unit/race tests and coverage pass
with Go 1.26.0 and Go 1.27.4 on macOS ARM64; combined statement coverage is 98.1%
with each. All 13 fuzz targets pass 10-second Go 1.26.0 compatibility smoke
campaigns. These short campaigns do not replace extended fuzzing; previous
extended campaigns and benchmarks refer to Go 1.27.4. Eight Linux ARM64 test
binaries cross-compile successfully (four packages with each toolchain), without
Linux ARM64 or Raspberry Pi execution. No operational relay or new hardware/
network interoperability is validated. Future implementations must repeat the
minimum-version gate; Go 1.27.4 remains the ordinary development toolchain.

## M5 target evidence (2026-12-11)

Maintainer-reported RC2 interoperability and resilience results are recorded in
[testing](../testing.md#m5-owner-confirmed-raspberry-pi-validation), separately
from automated verification for v0.1.0. Historical pending-trial statements
above describe their original milestones. Limited target observations do not
prove every vendor variant, extended saturation scenario or universal security.
