# Pure temporal accounting

This package has no policy, transport, timer, worker or configuration parser.
A Bank owns one shared state allocation: copying its wrapper does not duplicate
balances, pins, serials or leases. Calls require one sequential owner.

Buckets use integer nanotokens (N=1e9) and monotonic nanosecond Tick values.
Free balance `a` and aggregate escrow `h` satisfy `a+h*N <= burst*N`.
Lazy refill is `min((burst-h)*N, a+rate*dt)`. A ceil threshold is tested before
multiplication; repeated observations preserve fractional credit without floats.
Admission is final consumption. Output reservation moves free credit to escrow
atomically across at most three canonical scopes. Refund adds only the original
cost, capped by capacity after the other escrow. No lease increases the burst.

Started/spent releases its escrow without adding free credit. Uncertain without
Started or an attested NoFutureAttempt remains quarantined. Returned alone is
not a fence. NotSent attests no past or future attempt and refunds once.
Facts can be combined in one Apply: all are checked before financial mutation.
Contradictions latch irreversible fault; a resident post-refund contradiction
records one unfunded correction, never debits unrelated buckets or creates
credit. Reconciliation remains available after fault, but grants/handoffs do not.
Retired same-owner references are harmless; there is no unbounded tombstone log.

Client identities are IPv4 keys, without UDP ports. Reclaim requires every
bucket completely refilled, no subscriber pins and no lease pins. Full never
evicts live debt. Managed subscriber pins use one compact 16P backing inside
Bank; low-level pins cannot decrement them. ClientForSubscriberAt and LeaseAt
are read-only accounting lookups, not proofs of native work identity or policy.
LeaseAt remains available after fault for reconciliation. The service must
validate native owner/serial/slot and reciprocal links before using an index.

The ledger is bounded metadata, not another operational Q bank. There is no
rate cleanup sweep or independent lease-expiry refund. The authoritative work
lifecycle revokes dispatch rights before refund and controls storage return.
Actual TX timestamps, ClaimOnce, fences and copy limits require M2.6/M3.
The real-attempt bound relies on coherent attestations: at most one attempt per
lease, no future attempt after NotSent/fence, and no attempt after its deadline.
Under those conditions, attempts in an interval of duration tau are bounded by
`burst + rate*tau`. Settlement refills at observation Tick, never retroactively
at actual attempt time; an untrusted or contradictory binder cannot be repaired
retroactively by that mathematical bound.
Structural envelopes exclude allocator rounding, garbage, stacks and RSS.

## Implemented internal API and bounds

`New(Catalog, Limits) (*Bank, error)` checks the catalog and finite backing sizes.
`SpendAdmission(Tick, Admission) (ClientRef, Availability, error)` consumes admission;
`Availability(Tick, Output) (Availability, error)` prechecks output;
`Reserve(Tick, Output, Tick) (Lease, Availability, error)` creates escrow;
`Apply(Tick, Lease, Fact) error` settles attested facts. Vectors normalize duplicate
references with checked sums before checking credit. Availability distinguishes
Ready, Impossible, TemporaryUnavailable, BlockedExternal, NoRepresentableTick
and Full; Ready's Tick is inclusive, work deadlines exclusive.

`PinSubscriberAt(ClientRef, int)`, `UnpinSubscriberAt(int)` and
`ClientForSubscriberAt(int) (ClientRef, error)` use the sole 16P managed-pin table.
Low-level PinSubscriber/UnpinSubscriber share counts but cannot decrement managed
pins. `Owns`, `Index` and `LeaseAt(int) (Lease, error)` validate resident identity;
`Usage(Tick) (Usage, error)` exposes bounded counts. These are internal accounting
primitives: service authenticates native generations before any slot-based call.
No Bank is exposed through Engine. LeaseAt permits reconciliation after fault,
not new reservation or handoff. No rate sweep or independent clock exists.

Verified ARM64 sizes: Bucket 24, client/device 144, ledger 104, ClientRef/Lease 24,
subscriber pin 16. The service WorkBinding 24 and direct indices share the approved
211720 B delta; actual slabs plus root total 211328 B, root 632<=1024 B.
These are structural capacities, not measured RSS or heap peaks.

The service owns first-fence and actual-attempt validation. Its current
fence-incompatible Started path can latch fault without Spent, then accept a
NotSent refund with no correction (O-R3-1). This is an OPEN binding M2.6 prerequisite,
not a claim that every authentic contradictory attestation already consumes escrow.
M2.6 must align that settlement before its binder is authorized. Likewise, stale
retired leases do not preserve historical contradiction observability
(M24-R2-02/O-R3-2). Neither limitation grants new authority; no tombstone is added.
See the [service follow-up contract](../service/README.md#binding-follow-up-before-the-m26-binder).
