# Functional specification

Status: accepted architecture with implemented M1 components, completed M2 (M2.1–M2.7) pure
policy, SSDP correlation, NOTIFY deduplication, temporal accounting, WoL scheduling and service composition,
the M3.1 Linux UDP datagram transport, the M3.2 runtime event loop and the M3.3 `cerbix-relay` executable (CLI, static configuration check, signal handling). It is not production ready. M3.4 exercised the executable with real packets in a disposable Linux namespace and measured an owner-loop CPU saturation under SSDP Response fanout; M3.4-F reduced cleanup work to reached deadlines and occupied rows; M3.4-F2 (accepted, ADR-0010) stops cleanup at a verified fixed point and isolates Wake output budget and capacity from SSDP (see testing.md). M3 is complete and accepted; M4 (security and deployment) is complete and accepted, with the M4.1 service identity, capabilities and systemd unit, the M4.2 firewall guard, interface lifecycle, runtime topology checks (F2) and kernel drop counters (F3), and the M4.3 distribution, installation, upgrade and rollback procedures described in [deployment](deployment.md) and the M4.2 section below; all are container-verified, and Raspberry Pi validation is M5. Operational integration and device validation below remain
future acceptance criteria; §6 defines deduplication, §7 defines WoL scheduling and §8 defines temporal accounting.

## Implementation map

| Layer | Implemented contract | Boundary still pending |
|---|---|---|
| Configuration | [JSON v1](configuration.md): Decode, Validate, finite defaults | CLI and host readiness |
| SSDP syntax | [Datagram parsing](ssdp-validation.md): strict CRLF and atomic response concatenation | Representative real-device framing |
| SSDP semantics | Contextual matrix, typed owned snapshot, target/USN/LOCATION rules | Runtime authorization and egress |
| WoL | [Exact payload codec](wol-validation.md), MAC policy, standard generation and bounded scheduler | Operational binding and transmission |
| Static feasibility | [Preflight](preflight.md), joint witnesses and fail-closed gate | Application integration and runtime prerequisites |
| Static policy/egress | Owned conjunctive selectors, validated filtered output, compact provenance | Operational dispatch authority |
| SSDP state | Pending/coalescing, Accepted-only correlation/fanout, NOTIFY-only dedup, accounted admission/reservation, Coordinator/ClaimOnce and resource/Wake views | Raspberry Pi measurements |
| Transport | [Linux UDP sockets](../internal/transport/README.md), attested ingress metadata, Dispatch send and outcome mapping | Raspberry Pi validation |
| Runtime | [Single-owner loop](../internal/relay/README.md): ingress routing, ClaimOnce/Send/facts, Wake-driven timer, shutdown and fault handling | CLI, systemd, privileges, firewall (M4) |
| Temporal accounting | Bounded packet buckets, escrow ledger and client pinning | Actual attempt attestations and ClaimOnce |

Syntax acceptance, semantic validity, formal Config validity, static feasibility,
authorization and service availability must never be treated as interchangeable.

## 1. Scope and terminology

The initial system is an application relay for IPv4 across one configured pair
of interfaces. A client side issues searches and wake requests; a device side
contains explicitly authorized devices. Flow directions must be explicit.
Multiple devices are supported by the design. SSDP and WoL can be enabled
independently; neither enables the other implicitly.

The daemon must not bridge Ethernet, forward arbitrary IP traffic, proxy
HTTP/TCP sessions, relay arbitrary multicast, or change host interfaces, DHCP,
DNS, routing, firewall rules, or sysctl settings. Existing unicast routing is a
prerequisite, not a function of the relay. IPv6 is outside the initial scope.

An endpoint includes an IP address and UDP port. A device is a configured
identity with explicit network endpoints, WoL MACs, and allowed discovery types.
An IP address is a policy selector, not proof of device authenticity.

## 2. Configuration boundary

Configuration is external, versioned JSON. Unknown fields, invalid types,
ambiguous mappings, duplicate logical identities, invalid limits, and unexpected
interface/address associations must be rejected before transmission.
Policies default to deny. Interface selection must not silently fall back to
the default route. A missing interface is an explicit startup/runtime error.

The planned `--check-config` validates configuration without opening network
sockets or changing host state. `--config` selects the configuration file.
There is no hot reload in the first version. Operational files stay outside
the repository. The [JSON schema](configuration.md) is implemented. Decode applies
explicit defaults, Validate checks normalized values, and Analyze separately
checks semantic feasibility. The application must check both its error and
PassesGate before subsequent host/runtime prerequisites; no caller exists yet.
Host-interface checks and address-change policy remain future integration work.

## 3. SSDP message formats and ingress

SSDP uses IPv4 multicast group `239.255.255.250`, UDP port `1900`.
Recognized message kinds have these complete start-lines:

```text
M-SEARCH * HTTP/1.1
HTTP/1.1 200 OK
NOTIFY * HTTP/1.1
```

The wire representation must use validated line framing and header boundaries;
the display above is not a captured packet or a complete fixture.
Header names are case-insensitive. Values must be parsed according to their
semantics; do not lowercase URL paths, UUIDs, or all URNs indiscriminately.
There are no automatic selector aliases. The explicit `lg-thinq` profile permits
only the evidence-backed legacy SERVER declarations documented in the semantic
matrix; `strict` retains the standard declaration grammar. The full implemented [semantic matrix](ssdp-validation.md) distinguishes
required/optional/unused/forbidden fields and validated/opaque treatment.

Validate source subnet, ingress interface, destination address, and destination
port before relay processing. Receive destination address, interface index,
and truncation information from transport metadata. Wildcard binds do not imply
permission to accept any destination.

Reject malformed start-lines, ambiguous framing, prohibited control bytes,
critical duplicate headers, unsupported folding, truncated messages, and
oversized datagrams. Validation and bounds must precede allocation of pending
state or transmission. Required headers depend on message kind; do not impose
response headers on every announcement.

## 4. Search policy and response correlation

Accept M-SEARCH only from allowed client networks and interfaces. Validate HOST,
MAN, MX, and ST. MAN must identify discovery; HOST must match the configured
SSDP multicast destination. Search types must be explicitly permitted for the
relevant route/devices. No implicit `ssdp:all`, root-device, UUID, or other
wildcard discovery is authorized by the presence of a device.

Accepted requests are transmitted only on the configured device interface,
using the shared query socket. The validated request is not used to authorize
new devices. A multicast search can be received by other devices on that VLAN;
only configured device responses may be forwarded.

Pending state records the client endpoint, route, requested type, lifetime,
and applicable output budget. Equivalent requests may share a bounded search
window. Subscribers retain individual expirations. Duplicate requests must not
extend state indefinitely or bypass limits.

Accept unicast responses only from authorized device endpoints/interfaces, with
valid message structure, matching ST, consistent USN, permitted LOCATION, an
unexpired subscriber, and available rate/resource budget. The current JSON
schema has no USN identity-pinning field. USN structural coherence is not authentication; do not infer new identities or trust from a reply.
Do not send unsolicited replies to clients without pending state.

SSDP carries no relay transaction identifier. A shared socket and time windows
cannot prove which search caused a delayed response. A reply may be delivered
to multiple subscribers requesting the same type; a delayed reply can overlap a
later search window. This residual risk is accepted and must remain documented.
Do not describe this design as exact transaction correlation.

## 5. Concatenated responses

The owner reported multiple SSDP responses in individual UDP datagrams.
No representative public fixture has yet been obtained, and the precise
framing, final delimiters, and combinations of ST values remain unverified.

The parser must produce independently validated messages rather than merge
headers from different responses. Framing must be unambiguous and bounded.
Do not split on an arbitrary occurrence of a start-line inside an input value.
Do not accept a truncated prefix as a complete response.

Implemented syntactic contract: only complete header-only HTTP 200 responses
may be concatenated, with validated terminators and absent or syntactically zero
Content-Length. Any malformed part rejects the entire datagram atomically.
The parser does not perform authorization. Pure policy/egress and correlation
filter well-framed but semantically/policy-denied messages individually; operational
dispatch remains future integration work.
The implemented framing is not an assertion about the observed device's framing.

Synthetic parser tests may exercise invented edge cases, but must be labeled
as synthetic. Acceptance of real-device concatenation requires representative,
privacy-safe evidence or fixtures supplied or validated by the owner.

## 6. LOCATION, announcements, duplication, and loops

LOCATION must remain usable by the client through existing unicast routing.
The daemon neither fetches the URL nor proxies or rewrites its resource.
Validate URL structure and the configured device endpoint policy; reject
embedded credentials, ambiguous authorities, or unapproved hosts/schemes/ports.

Implemented URL/endpoint contract: HTTP/HTTPS with canonical literal IPv4 host,
configured host/scheme/effective port, no DNS, userinfo, fragment or ambiguous
encoding. See [URL grammar](ssdp-validation.md). Structural parsing and matching
are separate; optional recognized URLs remain validated wherever present.
Hostname-based advertisements require a new approved policy, not a fallback.

NOTIFY requires an authorized device source and separate NT/NTS allowlists.
Search allowlists do not implicitly authorize announcements. Announcements are
denied until explicitly configured. Handle `ssdp:alive`, `ssdp:byebye`, and
`ssdp:update` separately. In particular, byebye must not require LOCATION;
alive requires LOCATION/cache/server; update requires LOCATION/boot/config/next,
not CACHE-CONTROL. The [contextual matrix](ssdp-validation.md) defines conditional
requirements. Validate type/USN consistency; unknown or unused metadata is not
implicitly safe for policy, raw logs or forwarding. Alternative URLs such as
Application-URL require an explicit future egress decision and cannot inherit
LOCATION matching.

The bounded history requirement is implemented by the M2.2 identity/lifecycle
model and a single cache E exclusively for NOTIFY. Search/Response have no
WorkGuard cache and no temporal suppression across ingress events. M2.2 owner,
serial and slot identities, one-use transitions and ABA protection provide pure
work idempotence; Reserved coalescing remains unchanged. Operational ClaimOnce
is still required. E does not acquire/release Search/Response Q credits; its
independence does not remove future competition for the single global Q bank.
WoL is independent of this cache and its deduplication window.

A contextual Notify48 key contains WireDigest32, recipient IPv4/port, wire length,
and exact device/protocol/kind/subtype/route/ingress-side/egress-side/version
bytes. Plan/owner and fixed interface bindings are implicit. Device source UDP
port must be nonzero under D2 but is excluded from key identity; no source-port
pinning is added. SHA-256 from the Go standard library hashes ASCII
`cerbix-relay:ssdp:wire:v1`, a u32 big-endian wire length, then the exact filtered
egress bytes. Identity is intentionally byte-exact, with no extra semantic
normalization or URL rewriting. Hash equality is only a veto, never authority;
the accepted theoretical collision risk is false denial only.

Each authentic operation reserves separately; identical reservations may coexist
before the first Accepted. Dispatch is one-use and rechecks confirmed history.
History is confirmed only by Accepted with a known actual attempt time:
`HistoryEnd = attemptAt + Δ`. Its deadline is exclusive; no sliding TTL, implicit
renewal or automatic retry is allowed. Late Accepted cannot restart an expired
window at observation time. FailedSend, Indeterminate and NotSent do not confirm
Notify history. Outcome and ReturnTX are independent facts; unresolved ownership
pins records even after history expiry. No Accepted is inferred from a Response
DeliveryAttempted result. No live eviction is allowed; Full fails closed for the
new Notify operation, with atomic rollback and no permissive bypass. Legitimate
identical NOTIFY retransmissions within Δ after Accepted may be suppressed;
that accepted risk requires M5 interoperability tests, not the advertised max-age.

The original general WorkGuard/EchoTx proposal is superseded. With correct D2,
an exact local echo already has an excluded local/relay source; a source-rewritten
reflection would not match an exact echo tuple. An additional EchoTx veto adds
no demonstrated protection in that model and can confuse legitimate traffic.
There is no general EchoTx view. D2 remains unchanged and normative: explicit
one-way roles/routes/interfaces and endpoints, complete nontruncated metadata,
NonLocal origin, local-source exclusion and configured device/client selectors.
M3 must attest origin against all local addresses and apply the actual bindings
and disabled multicast loopback; the pure policy does not inspect the host.
Multiple relay instances and external reflectors require M3/M4 deployment
constraints. Anti-loop operation is not verified before M3/M5, and rewritten
reflections cannot be promised distinguishable from legitimate packets.

### M2.6 binding requirement (NR-02)

NotifyReservation is call-scoped, not a SendIntent. The future single-owner binder
must privately acquire the authentic lease, exact authorized wire and Plan-derived
endpoint as one non-substitutable association. No payload mutation after acquisition,
no re-pairing of lease/payload/endpoint and no authorization reconstructed from a
fingerprint or arbitrary bytes is allowed. ClaimOnce must consume that SAME
association. A valid cache lease or a cache miss does not replace operational gates.

Retain at most one payload copy per shared Q credit, with a bounded registry and
no unlimited history of handles or views. Outcome and ReturnTX must be attested
and ownership reconciled through final resolution/teardown. Enforce any operational
deadline stricter than the reservation without renewing it, and respect global
fault before any actual attempt. The structural feasibility 152+96=248≤256 B
is not approval of a future M2.6 layout: all coordinator resources must be recounted.
M2.6 acceptance must include negative mutation, re-pairing, replay, double ClaimOnce,
fault and ownership-release tests. M2.6 now implements the pure coordinator/ClaimOnce boundary described below;
transport behavior and attestations remain M3 work.

## 7. WoL formats, policy, and scheduling

The initial ingress is UDP destination port 9 to the explicitly configured
client-side broadcast, on an allowed interface and source subnet. Port 7,
unicast wake packets, and limited broadcast are not enabled implicitly.

Accepted payloads are exactly:

- Standard: six `FF` bytes followed by sixteen identical repetitions of the
  authorized six-byte destination MAC: 102 bytes total.
- ThinQ: the complete standard packet followed by six zero bytes and the five
  ASCII bytes `THINQ`: 113 bytes total.

Validate the entire payload, including every MAC repetition and all suffix
bytes. Reject unknown MACs, extra suffixes, concatenation, malformed lengths,
and unsupported authentication extensions. A secondary MAC observed during an
experiment must not be added automatically.

Regenerate a standard packet for the configured device and transmit only on
its configured device-side broadcast/interface. Never retransmit arbitrary
input bytes. Conversion from ThinQ does not preserve the ThinQ suffix.

M2.5 implements a pure deterministic scheduler in the accounted Engine, sharing
its immutable Plan, Bank and WorkBinding. No socket, autonomous timer, goroutine,
implicit clock or operational coordinator is introduced. One sequence per device
owns one inline standard 102-byte wire; `L=min(wol_queue,D)` bounds sequences.
Duplicates/cooldown requests are rejected, not coalesced or replayed later.
Pre-admission follows M2.4; semantic admission is non-refundable only for a
published sequence. Device busy state takes precedence over cooldown.

Configured send count N is 1–3 (default 3), spacing I is 1–1000 ms (default 200),
and cooldown C is 2000–60000 ms (default 2000); reduced settings are respected.
With internal validity floor F=1 second, `H=N*F+(N-1)*I` and
`SequenceEnd=t0+H`. Every attempt has that same immutable exclusive deadline.
First Due=t0; later Due=authenticated actualAt+I, or first definitive NotSent
observation+I. There is no catch-up, sliding extension or automatic retry.
These are eligibility times, not promised transmission times; defaults permit
0/200/400 ms only when authentic facts and resources allow them.

`AdmitWake`, `NextWake`, `HandoffWake`, then `WakeOffer` form the pure path.
NextWake consumes one slot only after atomic native identity, rate reservation,
escrow, shared work credit and reciprocal binding publication. Rate/Q/ledger
denial terminates remaining slots even for the first attempt; transient saturation
fragility is accepted for M5 validation. NotSent/revocation after publication does
not restore the slot. There is at most one resident attempt per sequence.
Handoff lends storage once; repeated Offer reads do not create another lease or
handoff. Offer aliases still require non-substitutable binding/ClaimOnce in M2.6.

Spacing and cooldown use the last authenticated actual attempt, including
FailedSend. NotSent and cancellation without an attempt create no cooldown debt.
Outcome, Started, Returned and Closure are independent facts. Unknown Indeterminate
terminates remaining slots and can quarantine escrow; Returned alone is not a
fence. The first trustworthy fence provides an immutable prudential upper bound,
not synthetic Started; an existing upper cooldown is never shortened. Debt survives
sequence recycle. Busy persists while ownership or reconciliation facts remain.
Authentic temporal incompatibility faults irreversibly and preserves prudential
Spent/correction one-use without validating an illicit timestamp. Bounds are
checked; post-handoff overflow preserves reconciliation rather than wrapping.
Expired Next/Handoff without attempt evidence is ordinary denial, not such a fault.

M25C-F1 remains classified Major: the Grant Started/Closure path now reuses native
Wake device/generation/backlink validation before financial or cooldown mutation.
The owner accepted the remediation on Codex verification; the additional Claude
R2 was waived, not passed. Three historical dimensional failures remain preserved
with pending352→360 and ResourceAccounting384→496 explanations; current unit gates
pass. This is completion of M2.5's pure model, not an operational relay approval.

M2.5 allowance: `256+16D+(224+4+24)L≤17408` resident bytes and 4096 scratch bytes.
Sequence≤224 B, device16 B, direct4L and conditional future control24L are bounded;
no second Plan/Bank/WorkBinding or external descriptor pool is added. External
payload capacity becomes `Q*max(B,102)` when WoL is enabled, replacing the old term.
Cumulative resident40209960/45694976 B, runtime scratch5070848/8388608 B and
total45280808/54083584 B distinguish structural capacity, occupancy, allocated
backing and conditional caller retention. Startup/runtime overhead and RSS are
separate; these values are not physical heap or latency measurements.

One K32 quantum uses persistent Legacy/Notify/Wake turns, with C2/C3 alternation
preserved. Coalesced credit-return notices allow Response progress without new
hold/tournament algorithms. At fixed Tick after the last pertinent event, the
bound is17221761 primitives /538181 quanta; Wake view visits≤6336 records.
Drain Runnable at fixed Tick; borrowed storage, outcome/fence waits and isolated
cooldown/refill must not cause polling. WakeWork can describe already owned work.

M2.6 remains responsible for ClaimOnce, NR-02 immutable lease/wire/endpoint pairing,
Offer alias protection, bounded registry, globally shared operational Q and
attested reconciliation. SSDP O-R3-1 is still open; Wake remediation does not fix
it. Late-event observability remains limited after retirement, without tombstones.
M3 provides real transport attestations; M5 must validate rate/Q saturation,
spacing/cooldown calibration and ThinQ/device interoperability on target hardware.

## 8. Resource limits and error handling

The implementation must bound datagram size, messages per datagram, header count
and line length, pending subscribers, response packets and bytes, rate buckets,
deduplication entries, queues, goroutines, timers, retries, and log volume.
Per-client and per-device controls must be combined with global limits.
Saturation must reject/coalesce input predictably and preserve process health.
Do not claim zero amplification merely because requests are allowlisted.

The following are approved starting values, now represented by finite config
fields and parser ceilings, not validated production guarantees. Pure M2.4
accounting enforces the approved catalog; operational enforcement remains M2.6/M3.
Full ranges/defaults are in [configuration](configuration.md):

| Parameter | Initial contract value | Evidence still needed |
|---|---:|---|
| Maximum SSDP UDP payload | 8192 bytes | Representative response sizes and truncation tests |
| Concatenated messages | 8 | Representative framing and load tests |
| Headers per message | 64 | Compatibility and malformed-input tests |
| Bytes per header line | 1024 | Compatibility and parser bounds |
| Search MX | 1–5 seconds | ThinQ and concurrent-client tests |
| Pending lifetime | Default/cap 10 seconds; minimum (MXmax+1) seconds | Approved initial 1-second margin is not a late-reply guarantee |
| Total pending subscribers | 1024 | Memory and fairness measurements |
| Pending subscribers per client | 16 | Multiple-controller behavior |
| Query UDP port | Explicit; 41900 in synthetic example | No default binding; firewall and collision checks |
| Multicast TTL | 2 | Target deployment isolation |
| Deduplication window | 1 second | No suppression of required events |
| WoL send count / spacing | 3 / 200 ms | Wake reliability and scheduler tests |
| WoL device cooldown | 2 seconds after last send | Flood and compatibility tests |

Initial Search/Response rates, bursts, response budgets, queues/cache and WoL
retry=0 are validated configuration data. The M2.4 catalog derives admission and
egress scopes from those same immutable values, without schema additions.
M2.6 composes shared Q, scheduling and pure shutdown reconciliation; real
transport integration remains a future gate.
No missing value means unlimited.
Static preflight requires at least one joint witness per active obligation; it
does not guarantee runtime capacity, delivery or that every authorized endpoint
and revision is covered. Reduced coverage is explicitly reported.

### M2.4 pure rate and accounting contract

`service.NewAccounted(Plan)` owns one private `ratelimit.Bank`; copies share the
same owner. `service.New` remains a structural regression model without Offers.
Four separate pre-parser globals charge known attested Search/Wake/Query/Notify
roles before parsing, including malformed/truncated/oversize input. Unknown roles
create no scope or parse work. D2 remains unchanged and precedes IP/device scope
creation; role/origin assertions must be obtained by M3, never inferred from wire.

Let Sc/Sg be configured Search client/global rates and Rd/Rg Response device/global
rates, including bursts. Pre scopes use 2Sc/2Sg for Search/Wake and 2Rd/2Rg for
Query/Notify, separated by role. Search admission costs one per ingress, including
coalesced requests; Response admission costs k eligible messages once before hold;
Notify admission costs one even on a history hit, in pools separate from Response.
WoL admission costs one published sequence (client/global/device); §7 defines scheduling.
k=0 grants no work; k beyond an admission burst denies atomically without splitting.

Egress uses packet buckets only: shared global Rg, client/device/multicast scopes Rd.
Search charges global+device-side multicast once, Response global+client-IP+device,
Notify global+device+client-side multicast, WoL global+device per standard 102-byte send.
Since M3.4-F2 (ADR-0010) the WoL global and device scopes are dedicated Wake buckets
derived from WoL fields, never Rg/Rd; see the M3.4-F2 section below.
Exact message/byte capacities and P7-R remain independent. For subscriber s,
`cost(s)=(1,|M_s|,B(M_s))`; the endpoint physical union U pays `cost(U)` once.
No subscriber pays messages exclusive to another; no partial-mask fitting or
implicit readmission is allowed. Rate deny for Response is an endpoint-terminal
decision, not a queued retry. Hold reevaluation never repays ingress admission.

Fixed-point N=10^9 uses explicit monotone nanosecond Tick, checked arithmetic and
lazy refill `a=min((c-h)N,a+r*dt)`, with `a+hN<=cN`. Escrow occupies burst capacity.
Admission is non-refundable; output reservation is atomic across at most three
scopes. Attested attempted/uncertain output consumes according to its facts;
NotSent refunds once within the remaining burst cap. Uncertain without Started
or an attested fence stays quarantined. Returned alone is storage return, not a
fence, outcome or refund. No automatic retry or independent rate-expiry refund.

Client keys are IPv4 without UDP ports; Kc=P. Resident subscribers pin their
client record through terminal states until authoritative recycle. No eviction
of debt/pins is allowed. Lease/Grant and native owner/serial/slot identities,
reciprocal WorkBinding and Never/Live/Retired certificates guard settlement/ABA;
no fingerprint, arbitrary payload or ledger index creates policy authority.
First fence is immutable; deadlines are exclusive; earlier valid attempts may
be observed late. An authentic attempt at/after deadline faults and retains
prudential Spent evidence, without publishing Active/history or inventing Started.
Resident post-refund contradictions record one unfunded correction, never debit
unrelated buckets. Fault irreversibly revokes new authority; ownership and valid
reconciliation persist. Accounting retirement does not imply premature storage release.

**M2.6 O-R3-1 resolution:** authentic Started or OutcomeKnown incompatible with
the first fence now preserves prudential Spent evidence before returning global
fault, preventing subsequent NotSent refund. No invalid timestamp becomes Active,
history or temporal authority. First-fence, same-Tick and one-use correction rules
are preserved. This supersedes the earlier open M2.4 observation without changing
Wake W7-R.

M24-R2-02/O-R3-2: retired Grant facts can be stale/no-op, without new authority
or credit. With fault already latched, native NotSent after retirement may be
recorded without refund, Active or history. M2.6/M3 MUST preserve ownership/fact
coherence until reconciliation, evaluate explicit Stale and define late-event
binding; no historical contradiction detection or extra tombstone is promised.
NR-02, ClaimOnce, one operational Q, bounded registry/budget and coordinated
RetryAt/Wake are composed by M2.6 below; M3 must preserve them before transmission. See the
[service contract](../internal/service/README.md#binding-follow-up-before-the-m26-binder).

Malformed or unauthorized inputs are dropped with bounded counters/logs.
Socket setup failure closes partially initialized resources; missing capabilities
or interfaces are actionable errors. Network failures must have bounded recovery
and no fallback to another route. The initial proposed lifecycle fails the
service as a whole on essential transport failure, pending integration review.

SIGTERM stops new work, cancels timers and workers, closes sockets, and completes
shutdown within a configured bound. Logging uses log/slog and omits payloads and
operational identifiers by default. Private diagnostics are opt-in and local.

## 9. Isolation and deployment acceptance

The daemon must not administer the firewall or disable global forwarding.
Dedicated protections are installed and reviewed separately, without flushing
or rewriting unrelated rules. They must survive relay stop/crash and be active
before dedicated interfaces become exposed. Ordering the relay alone is not a
proof of fail-closed startup. The M4.1 rootless model (`cerbix-relay` user,
`CAP_NET_BIND_SERVICE` only, [deployment](deployment.md)) is verified in a
disposable container and still needs verification on the target kernel. M4.2
provides the external guard and the guard → interfaces → relay activation order
(container-verified, see the M4.2 section), and M4.3 the installation and
migration procedures (container-verified); reboot, target and real migration
verification remain (M5).

The host's ordinary routing, DNS, Internet access, SSH, container networking,
media/web/file services, and Tailscale subnet/exit-node behavior must remain
available. Existing experimental route tables or interface names are not
universal product requirements. No production changes are authorized by this
specification alone.

## 10. Acceptance criteria and remaining gates

| Area | Acceptance criterion and test |
|---|---|
| Configuration | Invalid/unknown/ambiguous inputs rejected without network side effects |
| SSDP input | Valid allowed searches forwarded only on the selected interface; malformed or unauthorized input dropped |
| Correlation | Only valid unexpired subscribers receive authorized replies; expiry and late-reply risk covered with fake clocks |
| Concatenation | Every message framed and validated separately; representative device-compatible fixture still required |
| Announcements | NT/NTS/USN/LOCATION validated by kind; byebye without LOCATION handled correctly |
| WoL | Exact 102/113-byte packets accepted only for allowed MACs; all mutations and extra bytes rejected |
| Scheduling | No overlapping sequences per device; independent devices progress; cancellation and errors leave bounded state |
| Load | Floods cannot grow state, queues, timers or log volume beyond configured limits; output budgets enforced |
| Transport | Linux integration tests prove source/destination/interface selection, multicast/unicast/broadcast behavior, and no leakage |
| Lifecycle | Stop/crash/reboot and persistent protection validated, including interface activation failure paths |
| Regression | Host services and routing pass baseline checks; Tailscale tested from a genuinely remote network |
| Device compatibility | Cold-cache discovery, control, power-off and wake-up tested end-to-end with LG ThinQ |
| Portability | Protocol unit tests run on macOS; Linux ARM64 build verified; declared minimum Go compatibility checked |

Planned techniques include unit tests, fake clocks, parser fuzzing, race detector
where supported, isolated Linux integration, load tests and authorized device
tests. [Testing documentation](testing.md) distinguishes the pure tests already
run from future integration and device trials. Linux ARM64 tests have only been
cross-compiled with Go 1.26.0 and Go 1.27.4. The M1 gate recorded build,
vet, unit/race tests and 98.1% coverage on macOS ARM64 with both versions, plus
13 Go 1.26.0 fuzz smoke campaigns. The final M2.4 R3 gate separately records
Go 1.27.4 build/vet/unit/race and 91.7% coverage, Go 1.26.0 build/unit/layout,
and 35-second Bank/Accounted fuzz campaigns on Go 1.27.4.
There is no Linux ARM64/Raspberry Pi execution or new hardware/network
interoperability evidence. Go 1.27.4 remains the development toolchain; future
implementations must repeat minimum-version checks.

The architectural contract is approved. A complete operational specification
still depends on representative framing evidence, operational accounting/binding
and scheduling integration, and deployment/privilege evidence. JSON v1 and static preflight
are implemented; these remaining gates must stay visible.

## References

- [UPnP Device Architecture 2.0](https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf).
- Architecture decisions: [ADR-0003](adr/ADR-0003-ssdp-correlation.md),
  [ADR-0004](adr/ADR-0004-wol-thinq.md),
  [ADR-0006](adr/ADR-0006-security-firewall.md), and
  [ADR-0007](adr/ADR-0007-testing.md).

## M2.6 service composition

`service.NewCoordinator(Plan)` privately owns one accounted Engine and immutable
Plan. All Search/Response/Notify/Wake outbound work uses a single bounded Q
registry; Notify joins the same work-capacity checks, while E/history, logical
P7-R witness costs and physical union costs retain their meanings.

Acquisition yields opaque SendIntent identity only. ClaimOnce checks owner,
generation, current native authority and reciprocal ledger binding, copies the
exact private wire into an opaque Dispatch with immutable payload string and
exclusive deadline. Its endpoint derives from the same private registry association,
with no replaceable payload/endpoint fields. Dispatch is48 B, within external48Q. It accepts no substitute payload/endpoint/Offer. Copies
cannot dispatch again. M3 must use Claim as the final serialized gate immediately before attempting
that unchanged association and attest
real Started, outcome, return and no-future-attempt facts separately. Claim is not
a synthetic Started. M3 must enforce the deadline and origin/interface bindings.
The pure coordinator opens no sockets and cannot prevent arbitrary sends by code
outside the authorized API or revoke Go copies retained by an incorrect caller.

Shutdown revokes only unclaimed associations and cancels future work. Claimed
buffers remain borrowed until real reconciliation; unknown outcomes can remain
quarantined after Returned until Closure. A retired SendIntent returns explicit
Stale without authority/credit or historical contradiction detection. No tombstone,
clock, goroutine, autonomous timer or retry is added. Value copies share one owner;
concurrent use requires serialization by the future transport.

Coordinator.Resources adds an explicit registry capacity128+224Q≤28800 B,
within a32768 B component ceiling; actual ARM64 root72+record208Q is separately
reported. The global45694976 B resident and8388608 B scratch limits are unchanged,
as are all prior individual allowances. Conservative cumulative resident40238760 B,
runtime scratch5074944 B and total45313704 B (M2.6 figures; updated in the M3.4-F2 section) include a4096 B wrapper scratch
allowance and preserve existing external payload/descriptor terms. Capacity,
allocated backing, occupancy, caller retention, startup and RSS are distinct.

Advance runs31 Engine primitives plus one bounded registry reconciliation event;
the latter may call bounded O(R log R) native invalidation hooks. Engine O(1)
cleanup is preserved. Persistent cursors and a registry pass after Engine sweep
completion prevent stranded cancellation. The composed finite quiescence bound
and source-level accounting are in the [service contract](../internal/service/README.md#m26-pure-service-coordinator).
Drain Runnable at a fixed Tick; do not poll pins or assume ResponseWork promises
a new ticket. With no runnable work, wait for a deadline or real external fact.
M2.7 verification and M3 obligations follow; M3/M4/M5 gates remain.

## M2.7 final M2 gate and M3 transport obligations

M2.7 remediated M27-F1: acquisition reclaims completed registry records before
returning Full, so delayed retirement no longer denies Wake or Notify with a free Q
credit. It also remediated M27-F3: attempts timestamped before the ClaimOnce Tick are
rejected prudentially, without refund. Details are in the
[service contract](../internal/service/README.md#m27-final-m2-gate-remediation).
M2 is complete in the pure model and was accepted by the owner (checkpoint D). M3 must satisfy:

- **T1** A single goroutine owns the Coordinator; all ingress, Claim, facts and
  `Advance` are serialized through it.
- **T2** Monotonic time only (`time.Since(start)` in ns), never wall time. Clock
  regression is an internal error. Timestamps are never falsified, clamped or backdated.
- **T3** Nonblocking UDP sends. Sample the Tick immediately before the attempt, in
  the same serialized step as ClaimOnce, and check the exclusive deadline there:
  if Tick ≥ `Deadline()`, do not attempt.
- **T4** Attest NotSent only when no attempt occurred and none can occur later.
  Otherwise attest `Started` with the authentic sample. Linux scheduling stalls cannot
  be ruled out absolutely. A genuinely late attempt is reported truthfully and
  keeps the conservative fault behavior (M27-F2).
- **T5** Explicit errno/outcome mapping: full write is Accepted; a definite pre-wire
  error is FailedSend or NotSent per contract; an ambiguous result is Indeterminate.
  Then attest Closure/Returned. Teardown applies only to abort or crash paths.
- **T6** Authentic kernel ingress metadata: interface and destination from
  IP_PKTINFO, truncation from MSG_TRUNC, local-origin detection and real-MTU capacity.
- **T7** Exact association: send `Payload()` unchanged to `Endpoint()` (destination,
  source address/port and interface) read immediately after Claim. No re-routing or
  default-route fallback.
- **T8** Bounded progress: drain `Advance` at a fixed Tick and arm timers from
  `Wake()` deadlines instead of polling. A global fault stops new I/O, reconciles
  outstanding claims and exits non-zero for supervised restart. A faulted Coordinator
  is never reused.
- **T9** Transport code uses only `Coordinator` and never constructs an Engine.

Performance work (registry rescan, per-claim copies, fanout cost, Wake Q reserve)
is deferred until Raspberry Pi measurements. M3/M4/M5 gates remain.

## M3.1 Linux UDP transport

`internal/transport` implements the datagram layer only. The topology is derived
from the validated configuration for enabled capabilities: at most five exact-bind
IPv4 sockets, with no wildcard bind and no interface discovery. Opening is
all-or-nothing. Ingress uses `recvmsg` with `IP_PKTINFO` and `MSG_TRUNC` and builds
Metadata only after verifying truncation, control data, ifindex, header
destination and source. Origin comes from a per-datagram kernel bind probe, and
Local or Unknown origins are rejected. Egress sends only a claimed `Dispatch`:
exact socket match, `IP_PKTINFO` forcing interface and source, deadline sampled
immediately before one nonblocking `sendmsg`, explicit errno classification,
and no retry or routing fallback. This satisfies the transport parts of T3, T5,
T6 and T7. The owner loop and the T1, T2, T4 and T8 wiring are M3.2. Details,
options, privileges and resources are in the
[transport contract](../internal/transport/README.md).

## M3.2 runtime event loop

`internal/relay` implements T1, T2, T4 and T8 and wires T3, T5–T7 and T9. It
does this on top of the M2 Coordinator and the M3.1 transport, without new policy,
correlation, accounting or scheduling.

- **Ownership.** One owner goroutine performs all Coordinator calls, Send and Close.
- **Readers.** There is one reader per ingress socket, at most four. Each hands off
  one borrowed datagram on an unbuffered channel and waits for the owner's release
  before receiving again. The backlog stays in the kernel socket buffer.
- **Dispatch.** Each dispatch is ClaimOnce → one Send (deadline sampled before
  the syscall) → Started (only on an attempt, authentic sample) → Outcome →
  Closure → Returned, with Teardown only when Returned cannot be attested.
- **Timing.** Advance is drained at a fixed Tick. Outbound classes are served
  round-robin. One timer is armed from `Wake()`, and there is no polling.
- **Faults.** Global faults (observed with the read-only `Coordinator.Faulted`),
  clock regression and reader failures stop traffic. Shutdown still reconciles,
  and the process exits non-zero.
- **Inert configuration.** It opens nothing.

Details and resource bounds are in the [runtime contract](../internal/relay/README.md).

## M3.4-F2 cleanup convergence and Wake isolation

Accepted in [ADR-0010](adr/ADR-0010-cleanup-convergence-wake-isolation.md), including
the mixed-protocol `ssdp_queue` compatibility change. Configuration effects are in [configuration](configuration.md#limits-and-rates).

- **Fixed point.** Every reconciliation-enabling mutation bumps a private epoch;
  `Advance` only observes. The legacy ring is dormant after P+P+E consecutive
  non-mutating primitives, the Response domain after a complete unchanged pass,
  both with an unchanged epoch; any later mutation wakes them. Sweep allowance,
  exclusive deadlines and the worst-case bound are unchanged. A differential test
  against the full-allowance model checks identical observable state after every drain.
- **Wake output.** Wake frames charge only a Wake aggregate bucket and a Wake
  device bucket: per device `ceil(send_count·1000/cooldown_ms)`≥1 frames/s, burst
  `send_count`; aggregate × `min(wol_queue, devices)`. Maxima 2/s and 3 per device,
  128/s and 192 overall. Leases, escrow, refunds and prudential charging are
  unchanged. Total egress ≤ Rg + Wake aggregate.
- **Protected capacity.** With WoL enabled, `min(wol_queue, devices, Q−1)` slots of
  Q are kept free for Wake in native work, registry and rate leases; SSDP is limited
  to `Q − used − max(0, reserve − wake_held)`. Live SSDP work is never evicted. With
  SSDP and WoL enabled, `Q ≤ min(wol_queue, devices)` is a configuration error.
- **Termination.** Scheduling is unchanged: a denied frame still terminates its
  sequence; there is no retry. Each sequence is counted once by reason (completed,
  deadline, output_budget, capacity, unknown_attempt, cancelled, fault) in seven
  bounded counters exposed by `Coordinator.WakeTerminations`; the relay logs
  them at powers of two and in the shutdown summary, without identifiers.
- **Resources.** Response state 344→360 B, pending root 360→440 B (within existing
  allowances), rate buckets +1 global and +1 per device (+1560 B at D=64). Wake-level
  cumulative resident 40211536 B; with the registry 40240336 B, runtime scratch
  5074944 B, total 45315280 B within 54083584 B. Global allowances are unchanged.

## M4.2 firewall guard, interface lifecycle and UDP observability

- **Guard.** `cerbix-relay --print-nftables` derives a dedicated
  `table inet cerbix_relay` from the validated configuration: exact relay
  endpoints on input, no forwarding, and only the relay identity's exact
  endpoints on output of the two protected interfaces; everything else on them
  is dropped. The daemon still never loads or reads nftables; a separate unit
  loads the file atomically and has no stop action.
- **Activation order.** Guard, then manually activated VLAN profiles, then the
  relay, with `BindsTo=` and a read-only readiness check before each step
  ([deployment](deployment.md#firewall-and-interface-lifecycle)).
- **F2.** The owner loop checks the transport topology every second
  (`TopologyInterval`) and right after an attempted send fails with an
  interface errno. Missing, replaced or down interfaces, a changed address or
  `ip_nonlocal_bind≠0` stop traffic and exit 1 after outcomes already observed
  are recorded; there is no rebinding or fallback. Opening also requires the
  interfaces to be administratively up. This 1-second ticker is the only
  periodic wakeup besides the `Wake()` timer. Detection is bounded by the
  interval, not instantaneous.
- **F3.** Ingress sockets enable `SO_RXQ_OVFL`; the cumulative uint32 kernel drop
  count is converted with modular differences into bounded per-role totals,
  logged at powers of two and in the shutdown summary, separately from
  malformed, denied, rate-limited and failed traffic. Drops show up only with a
  later datagram on the same socket.
