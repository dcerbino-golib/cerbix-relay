# ADR-0001: Go and supported platforms

Status: Accepted; minimum Go 1.26.0, tested compiler Go 1.27.4; maintainer-reported Linux ARM64 target validation in M5.
Date: 2026-12-01

## Context

The service needs a maintainable application core and an explicit Linux network
transport, while allowing protocol development on a different operating system.

## Decision

Use Go for production. The current development environment is macOS ARM64 with
Go 1.27.4; the first production target is Linux ARM64 on Raspberry Pi. Python
remains an experimental reference. Isolate Linux transport with build constraints.

The initial module declares Go 1.26.0 as its minimum, independently of the
development toolchain. This chooses a currently maintained Go release line
without requiring the exact toolchain patch used by the maintainer. GVM is
optional; use a maintained patch release of a supported toolchain.

## Consequences

Protocol logic must be testable on macOS and Linux ARM64 builds must be checked.
Minimum-toolchain compatibility is not yet demonstrated; review the minimum
against actual APIs and dependencies when implementation starts. No build,
runtime, or test may require personal-brain, maintainer tokens, or GVM.

## M1 consolidation (2026-12-02)

The initial language/platform decision above is preserved. Pure Go components
now exist and are tested with Go 1.27.4 on macOS ARM64. Go 1.26 compatibility is
still unverified; Linux ARM64 evidence is cross-compilation, not execution.
No Linux transport or production deployment is implemented. See [testing](../testing.md).

## M1.5-C.2 compatibility verification (2026-12-02)

The minimum-version verification gap recorded in Consequences and the earlier
M1 consolidation above is now closed for the current pure components. Go 1.26.0
remains the declared minimum; Go 1.27.4 remains the ordinary development
toolchain. Both pass build, vet, unit/race tests and coverage on macOS ARM64.
All 13 fuzz targets pass short Go 1.26.0 compatibility smoke campaigns; earlier
extended campaigns and benchmarks remain Go 1.27.4 evidence. Both toolchains
cross-compile the four Linux ARM64 test binaries; no Linux or Raspberry Pi
execution is claimed. Future implementations must repeat minimum-version
checks. The original Decision and historical evidence are unchanged.

## Target validation (2026-12-11)

The maintainer confirmed RC2 operation on Raspberry Pi 4 / Debian 13.8 ARM64. This
supersedes the historical pending-execution statements for that tested setup,
not for every Linux platform. Local release verification checks cover Go 1.26.0
compatibility and Go 1.27.4 verification; cross-build and hardware evidence remain
separate. See [testing](../testing.md#m5-owner-confirmed-raspberry-pi-validation).
