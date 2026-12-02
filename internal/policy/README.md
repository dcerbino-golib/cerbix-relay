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
All prepared payloads (including Search, Notify and WoL) still require future
runtime admission, state/resource checks and dispatch authorization.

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
