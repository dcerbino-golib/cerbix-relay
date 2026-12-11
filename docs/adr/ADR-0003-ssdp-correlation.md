# ADR-0003: SSDP contract and correlation

Status: Accepted design; operational integration implemented; limited maintainer-reported LG target validation in M5.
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
all bytes after the colon, including OWS and opaque obs-text, for separate semantic
validation. Parsing does not establish that a message is safe to forward.

Limits are explicit and positive, capped at 8192 datagram bytes, eight responses,
64 headers per message, and 1024 bytes per line including CRLF. Only complete
HTTP/1.1 200 responses may be concatenated, and any error rejects the entire
datagram. Returned data is independent of the input buffer. Concatenation
fixtures are synthetic; representative real LG framing remains unverified.

M1.4 adds `ValidateMessage(Message, Profile, Limits) (SemanticMessage, error)`.
It rechecks syntax and budgets for directly constructed messages and enforces
the approved contextual requirements for searches, responses, alive, byebye,
and update. Consumed fields have strict semantic grammars; known but unused
fields and unknown extensions stay opaque under the syntax and size limits.
All 21 critical singleton headers still reject duplicates. NEXTBOOTID is checked
against the interpreted notification subtype; global TE/TCPPORT prohibitions
are checked independently of that subtype. Error precedence is deterministic.

Typed results preserve targets and USNs without implicit allowlist equivalents.
For response type targets, the USN suffix version can equal or exceed ST; NOTIFY
requires equality with NT. UPnP declarations and UUIDs do not authenticate devices.
Both explicit profiles, `strict` and `lg-thinq`, initially enforce identical
rules. No undocumented compatibility fallback is provided.

`ParseLocation` checks the approved bounded HTTP/HTTPS URL subset with canonical
literal IPv4 hosts. `MatchLocation` separately checks an explicit host, scheme,
and effective-port rule without DNS, HTTP, or other host-dependent checks.
Optional recognized LOCATION/SECURELOCATION fields are structurally validated
even outside their usual contexts; secure locations require HTTPS.

SemanticMessage owns a snapshot and exposes typed values and independent
collection copies. DATE, CPUUID, and other non-consumed metadata are explicitly
opaque, not approved for policy, raw logging, or forwarding. Future egress
handling of extensions and alternative URLs remains a separate decision.
Consumers must keep the representation they use consistent with the validated
snapshot; validating one Message and forwarding a modified original is unsafe.
Validation and endpoint matching do not grant traffic authorization.

Unit tests, race detection, coverage, fuzzing, and allocation benchmarks have run
with Go 1.27.4 on macOS ARM64. Coverage measurements are revision-specific.
Linux ARM64 tests have
only been cross-compiled, not executed; Go 1.26 compatibility is unverified.
Authorization, correlation, transport, and egress remain unimplemented. No new
network or hardware tests have been performed. Synthetic fixtures do not verify
LG ThinQ/DIAL compatibility or close the real-device framing gate.

## M1 consolidation (2026-12-02)

The initial shared-socket/correlation decision remains future runtime work.
The later approved semantic revisions distinguish validated consumed fields from
opaque unused metadata; generic HTTP USER-AGENT does not infer a UPnP revision,
and response USN type versions may exceed ST without allowlist equivalence.
These are explicit refinements, not retroactive claims about the first draft.
The full implemented [syntax/semantic contract](../ssdp-validation.md) is the
self-contained reference; numeric minima and per-configuration feasibility are
consolidated in [ADR-0009](ADR-0009-semantic-preflight.md).
CONFIGID retains the approved 31-bit receive domain, including the upper reserved
range; structural acceptance does not certify assignment or identity. No egress,
correlation, LG/DIAL interoperability or real-device framing is claimed.

## M1.5-C.2 compatibility verification (2026-12-02)

The earlier implementation-status statement that Go 1.26 compatibility was
unverified is superseded for the current pure SSDP package. Go 1.26.0 and
Go 1.27.4 pass local build, vet, unit/race tests and coverage on macOS ARM64.
SSDP fuzz targets pass short Go 1.26.0 compatibility smoke campaigns; earlier
extended fuzzing and benchmarks refer to Go 1.27.4. Linux ARM64 tests compile
with both toolchains but remain unexecuted. Real-device framing/interoperability,
authorization, correlation and egress remain unverified or unimplemented as
stated above. Future implementations require renewed minimum-version checks.

## M2.3 consolidation (2026-12-04)

This section supersedes earlier historical implementation-scope statements.
M2.1/M2.2 implement pure policy/egress, provenance, pending/coalescing and
Accepted-only correlation/fanout. M2.3 NOTIFY deduplication is implemented and
independently reviewed at commit `ea881e2be3582545ea7e6c178afbd68e63624e53`.
The operational coordinator, transport and real-device gates remain pending.

The final bounded-history decision is M2.2 identity/lifecycle idempotence plus
one cache E exclusively for NOTIFY. There is no Search/Response WorkGuard,
no cross-ingress temporal Search/Response suppression and no general EchoTx view.
Original proposal A's broader guards duplicated M2.2 one-use/ABA protection and
could let a Search consume the cache capacity needed by its own Response.
An exact echo is already excluded by correct D2; an identity-rewritten reflection
cannot reliably be recognized by an exact tuple. The simpler scope preserves
legitimate retries, coalescing, causal hold and recipient fanout without a new
cache dependency. Independence from E does not eliminate shared-Q contention.
WoL scheduling/cooldown remain independent of NOTIFY history.

D2 is unchanged and normative: validate role, route, interface, IPv4 endpoints,
length/truncation, configured sources and NonLocal origin before cache admission.
M3 must attest all local-source exclusion/bindings and disable multicast loopback;
multiple relays/reflectors require deployment constraints. No operational
anti-loop, ThinQ/DIAL or rewritten-reflection guarantee is established before M3/M5.

Notify48 uses a 32 B SHA-256 digest of ASCII `cerbix-relay:ssdp:wire:v1`, u32
big-endian length and exact filtered egress wire; recipient IPv4/port, length and
eight context tags are exact. Plan/owner/bindings are implicit; device source
port is checked nonzero but excluded. No extra semantic normalization is added.
A fingerprint is only a veto and never reconstructs provenance or send authority;
the theoretical collision risk is accepted solely as false denial.

Separate operations may reserve before Accepted; dispatch is one-use and
rechecks history. Only Accepted with a known attempt time confirms history,
ending exclusively at attemptAt+Δ, never observationAt+Δ. No sliding TTL,
implicit renewal, extra retry or live eviction is permitted. Full is fail-closed
and atomic. Outcome and ReturnTX remain independent; expired history can remain
pinned until ownership/outcome reconciliation. FailedSend/Indeterminate/NotSent
create no confirmed history, and Response DeliveryAttempted is not Accepted.
Identical legitimate NOTIFY retransmissions can be suppressed within Δ; M5 must
validate that accepted interoperability risk.

NR-02 is a binding M2.6 requirement: privately acquire a call-scoped
NotifyReservation's authentic lease, exact wire and Plan-derived endpoint as a
non-substitutable association. Do not mutate payload, re-pair fields or infer
authority from arbitrary bytes/hash. ClaimOnce must use that same association,
with one payload copy per shared Q credit, a bounded registry and bounded handle
retention. Attest outcome/ReturnTX and reconcile ownership; enforce any stricter
operational deadline without renewal and global fault before an actual attempt.
152+96=248≤256 B is feasibility only, not approval of the coordinator layout.
M2.6 must recount its resources and test mutation, re-pairing, replay, double
ClaimOnce, fault and ownership release. See the normative
[deduplication and binder contract](../functional-spec.md#6-location-announcements-duplication-and-loops).

## M5.2-F1 implementation note

Local replay of private LG interoperability evidence reproduced a SERVER
semantic rejection before LOCATION and pending correlation. The explicit
`lg-thinq` profile now recognizes three finite legacy SERVER declarations as
UPnP 1.0; see [the exact contract](../ssdp-validation.md). Strict parsing,
selector matching, same-device URL policy and bounded correlation remain in
force. This compatibility correction preserves received SERVER values on
egress and does not authorize destinations or establish real-device success.
Dynamic LOCATION ports remain explicitly configured; the evidence does not
justify wildcard or learned destinations.

## M5 evidence boundary (2026-12-11)

The maintainer confirmed RC2 Raspberry Pi/LG ThinQ functionality; see
[testing](../testing.md#m5-owner-confirmed-raspberry-pi-validation). Earlier
milestone statements retain their historical scope. This does not establish
all LG/UPnP/vendor variants or change the accepted runtime contract.
