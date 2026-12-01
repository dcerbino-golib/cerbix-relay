# ADR-0004: Wake-on-LAN and ThinQ compatibility

Status: Accepted design; implementation has not started.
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
