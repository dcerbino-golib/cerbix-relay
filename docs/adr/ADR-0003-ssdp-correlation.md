# ADR-0003: SSDP contract and correlation

Status: Accepted design; implementation has not started.
Date: 2026-12-01

## Context

SSDP input is untrusted. A shared relay socket cannot establish exact
transaction identity, and concatenated responses require verified framing.

## Decision

Use strict parsing and header validation, a shared device-side query socket,
bounded pending requests and time windows. Apply ST/NT/NTS allowlists, LOCATION
validation, deduplication, rate/resource limits, and loop prevention. Keep LG
ThinQ compatibility explicit rather than weakening the generic parser silently.

Support concatenated responses only through independently framed and validated
messages, verified with representative privacy-safe fixtures.

## Consequences

Imperfect correlation remains an accepted residual risk, including delayed
responses overlapping later searches. Representative concatenation fixtures
are still missing; do not claim that invented synthetic cases reproduce device
behavior. See the [functional specification](../functional-spec.md) for the
contract and provisional parameters, which need compatibility and load tests.
