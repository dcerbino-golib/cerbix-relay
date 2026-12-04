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
Structural envelopes exclude allocator rounding, garbage, stacks and RSS.
