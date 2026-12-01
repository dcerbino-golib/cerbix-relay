# ADR-0003: SSDP contract and correlation

Status: Accepted design; syntactic parser implemented; semantic validation and correlation pending.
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

## Implementation status

M1.3 implements a pure, OS-independent `internal/ssdp` syntactic datagram parser.
It accepts the three exact approved start-lines, strict CRLF header framing,
no body, no Transfer-Encoding, and absent or syntactically zero Content-Length
(ASCII SP/HTAB around one `0`). Critical singleton headers reject duplicates
case-insensitively; unknown repeated headers retain their order. Values preserve
all bytes after the colon, including OWS and opaque obs-text, for future semantic
validation. Parsing does not establish that a message is safe to forward.

Limits are explicit and positive, capped at 8192 datagram bytes, eight responses,
64 headers per message, and 1024 bytes per line including CRLF. Only complete
HTTP/1.1 200 responses may be concatenated, and any error rejects the entire
datagram. Returned data is independent of the input buffer. Concatenation
fixtures are synthetic; representative real LG framing remains unverified.

Unit tests, race detection, coverage, fuzzing, and allocation benchmarks have run
with Go 1.27.4 on macOS ARM64. Statement coverage is 98.4%. Linux ARM64 tests have
only been cross-compiled, not executed; Go 1.26 compatibility is unverified.
Semantic validation, required-field/profile rules, authorization, correlation,
transport, and forwarding remain unimplemented. No new network or hardware tests
have been performed. These results do not close the interoperability gate.
