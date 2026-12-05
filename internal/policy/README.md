# Static policy and egress preparation

`Compile(config.Config)` owns a deep copy, validates it and requires the preflight
gate on that same copy. Separate compilations have distinct device reference
domains. An inert configuration compiles without traffic capabilities. No host
readiness or unapproved runtime budget is required by static compilation.

`EvaluateSSDP(Metadata, []byte)` atomically parses a datagram, then returns owned
per-message/per-device candidates and numeric denial issues. `EvaluateWoL`
returns a statically eligible configured MAC. Metadata explicitly names route,
role, logical side/interface, IPv4 UDP endpoints, length, truncation and origin.
Missing/unknown/inconsistent assertions fail closed. M3 must actually obtain and
verify these assertions; policy does not inspect the host or authenticate IPs.

`PrepareSSDP(Candidate)` filters the candidate's owned semantic snapshot through
the restrictive contextual matrix, preserves value bytes/order, emits lowercase
names and revalidates the output. Application-URL, WAKEUP, DATE, CPUUID,
SEARCHPORT and unknown extensions are omitted. LOCATION and SECURELOCATION must
match the same device even if subsequently omitted. No URL is rewritten.
`ComposeSSDP([]PreparedMessage)` only composes an ordered, duplicate-free subset
from one ingress datagram and device, within configured limits. Syntax failure
never yields a recoverable partial batch. No fanout or recipient selection exists.

`SearchMatchesResponse` is only a static same-device exact-target/all compatibility
check. It is not pending membership, an Accepted event or a temporal verdict.
Response prepared datagrams report `RequiresPending()` and expose no destination.
There is no dispatch permission type, pending boolean, send API or dispatch path.
All prepared payloads (including Search, Notify and WoL) require service
admission and state/resource checks. M2.4 provides pure temporal accounting;
operational dispatch authorization remains M2.6/M3.

`PrepareWoL(WakeCandidate)` regenerates exactly 102 standard bytes. Its abstract
endpoint selects the device interface/IP, an ephemeral source port and the
configured device broadcast at UDP 9. There is no scheduling or cooldown here.

Plan and results are immutable and may be read concurrently. Accessors return
values or independent slices; callers must not mutate arguments concurrently
with calls. All zero reference/result values fail closed or expose empty data.
Errors contain closed codes only; no payload or input identifiers are logged.
No external dependency, socket, host lookup, operational goroutine or timer is
introduced. These synthetic tests do not establish ThinQ/DIAL interoperability;
restrictive omissions and lowercase names remain explicit compatibility risks.

`CorrelationParameters()` returns existing limits from the same owned Plan as
values, without adding defaults or runtime readiness requirements.
`ProveCorrelation(Candidate)` derives an opaque `CorrelationProof` only for an
authentic Search or Response of that Plan. `OwnsProof` checks its reference domain.
The proof keeps a device and configured selector index, message index and immutable
ingress identity. Search proofs retain no parsed batch, headers, raw or semantic
snapshot. The validated Search MX is a scalar in the proof. Separate evaluations
have distinct `IngressRef` identities even for identical bytes.

Response references share one private owned raw datagram per ingress.
`ReevaluateResponse(IngressRef)` reparses and reapplies per-device policy to those
original bytes and metadata, preserving the ingress identity and message indices.
It accepts no replacement bytes or assertions. Newly parsed batches still cannot
be mixed with other parse instances by `ComposeSSDP`.
`SearchProofMatchesResponse` is the compact equivalent of the static matcher;
neither a proof, a reference nor a true match grants pending or dispatch authority.
There is no serializer from proof, runtime correlation, hold queue or send path.

`Plan.DedupParameters()` returns an independent value snapshot of existing
SSDP enabled/entries/window configuration. Zero Plan fails closed. It adds no
schema keys, runtime readiness, reservations or send authority; the same Plan's
CorrelationParameters supplies the remaining limits. NOTIFY egress is evaluated,
prepared and composed normally before service derives a private dedup key.

## Rate classification

RateParameters is a scalar snapshot of the same immutable Plan, never a grant.
ClassifyRateIngress reuses the existing metadata validator without SSDP parsing.
IngressScope is opaque and rejects foreign/zero Plans, disabled protocols,
unknown devices and invalid D2 assertions. It does not replace semantic policy.
The pre-global role is supplied by the future attested transport binding, not
by a parsed start-line. Client identity is IPv4 without its source UDP port.
Source ports still undergo the unchanged D2 nonzero check. No schema or
metadata authorization rule is changed by this accounting classification.

The implemented accessors are `Plan.RateParameters() (RateParameters, error)`,
`Plan.ClassifyRateIngress(Metadata, int) (IngressScope, error)` and
`Plan.OwnsIngressScope(IngressScope) bool`. Scope exposes `Role()`,
`ClientIPv4() ([4]byte, bool)` and `Device() DeviceRef`; none is send permission.
`service.NewAccounted` consumes these values from its own Plan, with no mutable
Config attachment. D2, D8-R egress, D9-R capacity and D10-R outcome/accounting
remain separate checks. M2.4 added no schema fields or policy authorization rule.

`WakeParameters` returns only scalar values from the same immutable Plan:
WoL enablement, configured count, minimum interval, cooldown and sequence queue.
It creates no device reservation, cooldown state or permission to transmit.
