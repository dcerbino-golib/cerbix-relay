# ADR-0007: Verification strategy

Status: Accepted design; relay tests have not started.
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
