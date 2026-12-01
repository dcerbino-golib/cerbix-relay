# ADR-0004: Wake-on-LAN and ThinQ compatibility

Status: Accepted design; internal codec implemented, relay integration pending.
Date: 2026-12-01

## Context

Wake-up requires explicitly authorized device identities and safe handling of
broadcast requests without blocking other clients or devices.

## Decision

Validate entire standard 102-byte and ThinQ 113-byte payloads against a MAC
allowlist. Regenerate the standard packet for allowed devices; do not retransmit
arbitrary input or automatically authorize unknown MACs.

Use per-device cooldown, a nonblocking scheduler, cancellable timers, and bounded
queues/retransmissions. Experimental timings are initial test candidates only.

## Consequences

Every repeated MAC and suffix byte matters. Other formats require explicit
review. Device compatibility, timing, cancellation, concurrent requests, and
error recovery must be tested before release; reported Python results do not
validate the future Go implementation.

## Implementation status

The internal Wake-on-LAN payload codec is implemented and tested with Go 1.27.4
on macOS ARM64. It parses complete standard and ThinQ packets, validates the
destination and repetitions, and regenerates standard packets without network
operations. Parsing does not grant transmission authorization.

The authorization policy and scheduler, including per-device cooldown and
retransmission timing, are not implemented. There is no runnable relay yet.

Go 1.26 compatibility is not verified. Linux ARM64 has only been checked by
cross-compiling the tests; those tests were not executed on that platform.
No new network or hardware tests have been performed. These implementation
updates do not change the accepted architectural decision above.
