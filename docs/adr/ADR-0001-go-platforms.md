# ADR-0001: Go and supported platforms

Status: Accepted design; implementation has not started.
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
