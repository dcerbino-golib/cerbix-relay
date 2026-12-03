# Pure SSDP pending lifecycle

`New(policy.Plan)` creates one logical owner with finite subscriber, physical
search and membership slots. Engine copies share that owner. Calls must be
serialized by the caller; there are no sockets, timers or operational goroutines.

`AdmitSearch(Tick, policy.Metadata, []byte)` is the Search admission boundary;
`ObserveResponse` is the separate Response ingress boundary described below.
`AdmitSearch` evaluates Search ingress using its own Plan, then creates the proof and prepared
wire from the same authentic Candidate within one call. It accepts neither
external proofs nor a proof/wire pair. Only compact proofs, ingress identity,
device memberships, configured endpoint and owned canonical wire survive.

Byte-identical prepared Search outputs and identical complete endpoints share
one physical search while Reserved, including across client endpoints. Each
subscriber keeps its own proof origin, device set and expiry. `ssdp:all` does
not expand a device's configured selectors. Suppression of an identical client
request applies only while all its groups are useful and Reserved. After seal,
a repeated client request requires independent admission and cannot join the
old physical search. All client ports share the configured per-IP pending cap.

`NextSearch` identifies the oldest useful Reserved job. `SealSearch` records
the caller's abstract dispatch event, seals membership and lends TX ownership.
It returns a `SearchAttempt`, **not** an operational SendIntent or permission to
send. A future complete coordinator must apply dedup/loop/rate/output gates
before recording a real dispatch. This package supplies no permissive substitute
for those missing gates. Response preparation/reservation is described below;
operational Response transmission remains unimplemented.

`ObserveOutcome` records Accepted, FailedSend, Indeterminate or NotSent for
the exact AttemptID. Only Accepted before the exclusive ack deadline with a
live membership activates the physical search. Accepted means local UDP
acceptance, not device delivery. Failed/Accepted require a known attempt Tick;
Indeterminate can conservatively represent an unknown attempt time. NotSent
asserts no attempt. No additional attempt or automatic relay retry is scheduled.

`ReturnTX` confirms storage is no longer borrowed, independently of the outcome.
Work credit and wire wait for both facts. `Teardown` confirms final ownership
return and records Indeterminate if no outcome was received. Expiry/cancel alone
does not release borrowed storage or an unresolved lease. Duplicate events do
not release/charge twice. Contradictory live outcomes latch a fault: no new
admission/seal, cleanup and TX reconciliation remain available. Retired IDs are
unknown no-ops; serials and owner identities are never recycled or wrapped.

Tick is injected monotonic nanoseconds, zero valid. Observed sequential calls
are never reordered, even at the same Tick. Invalid regression/overflow fails
closed. Every admission has `expiry=t0+PendingTTL`, never renewed by joins.
The original Reserved queue lifetime and FIFO position are not extended by a
join. At seal, late members lacking a full MX window are disabled; the fixed
ack deadline becomes the maximum expiry of the remaining sealed members,
so `A_eff=ackDeadline-dispatchTick <= PendingTTL`. All boundaries are exclusive.

`Advance` visits at most 32 primitive slots/links per call. Call it again as
often as needed while `Progress.Runnable`; this is not a frequency limit.
`BlockedTX`/`AwaitingOutcome` identify external facts that cleanup cannot invent.
`QueuedWork` independently reports unsealed Search work (not send permission).
These flags distinguish executable work from pending external facts; C.3 adds
the conservative ResponseWork indication described below.
In quiescent state, two complete cursor rings suffice to unlink expired
memberships and reclaim unborrowed parents. Existing cursors are not reset by
new events. Terminal linked records still occupy capacity until reclaimed.

P/Pc bound subscribers, W<=P physical records, J=P*D device memberships, and
one Q work bank covers Reserved through TX. Returning a TX does not create
another Q pool. Response jobs and delivery reservations use this same bank, not a second Q.
No live record is evicted. Failed admission leaves structural reservations
unchanged; observed Tick/sequence can still advance. Slots are reserved atomically
before commit. `Statistics.CapacityCharge` uses the approved C.2 allowances
for arrays/origins/indices/maximum wire; it is not measured heap or the final
C.4 accounting budget. The immutable Plan is shared and accounted separately.

Diagnostic views use the last observed Tick and return independent copies.
Subscriber State Reserved means a live logical subscription, not a physical
dispatch state; inspect each PhysicalView for Reserved/Dispatched/Active status.
PhysicalView.Members counts resident device memberships, including stale links
awaiting cleanup. Snapshots and SearchAttempt payload copies are caller-owned;
callers must not retain unlimited copies. No view is delivery authorization.

Lookups by opaque ID are O(1). Read/admission/seal selection scans are finite:
at most P/W/J configured slots and at most D candidate groups, with byte compares
bounded by B. Cleanup itself never scans secondary lists inside one step.
Hold, Response correlation and fanout reservations are implemented below. Final
global accounting, rate limiting, deduplication and transport remain unimplemented. Synthetic tests do not establish
LG ThinQ/DIAL interoperability or Linux execution.

## Response correlation and delivery reservations (C.3)

`ObserveResponse(Tick, Metadata, []byte)` evaluates the original datagram using
this owner's Plan. Invalid framing rejects the datagram; semantic/policy filtering
preserves original message indices. The snapshot contains one compact origin,
proofs and original subscriber/physical/attempt/edge identities. Later searches
cannot join it. Dispatched associations hold; Active associations can queue work.
No resident Candidate, semantic message or prepared message is retained.

H=min(P,Q), hW=hD=min(H,Rp), bW=min(hW*B,Rb), R<=H+Q. Raw is owned once by policy,
including batches shared by hold and job. Association/link capacity is 64*R*P;
endpoint history is separately bounded by 64*R*P. Exact arrays are allocated
lazily at the first useful Response. Search slots are pinned while response
associations retain accounting, preventing cancellation/slot-reuse confusion.

`Advance` promotes original in-flight associations after Accepted. It reclaims
failed/cancelled/expired associations at <=32 primitive steps per call, shared
with Search cleanup. It does not parse or walk secondary lists in a primitive.
The response cursor visits batches, associations, endpoint records, individual
witnesses and ticket parents. Fixed-Tick quiescent progress uses four augmented rings, including the bounded
chronological selection passes described below;
borrowed committed deliveries remain blocked until an explicit return fact.
`Progress.ResponseWork` conservatively signals unborrowed jobs/reserved tickets;
it is not permission to transmit or a promise of an immediately available new
candidate. Process outstanding tickets, and drain `Runnable` at a fixed Tick
when necessary before requesting further work. Do not busy-loop `NextDelivery`
on `ResponseWork` alone; wait for external TX/outcome/borrow facts when blocked.
A done ticket still occupies its slot until cleanup; requesting another delivery
before reclamation can produce a terminal Full decision.

`NextDelivery(Tick, policy.Cost)` chooses the oldest granted job and first ready
endpoint in AddrPort order, reevaluates that origin and intersects original
proofs/indices. For each subscriber, logical cost is (1, |M_s|, B(M_s)); the
physical cost is (1, |union M_s|, B(union M_s)). One individual-budget pass is
used. An excluded subscriber cannot donate authorization or be readmitted.
The explicit physical capacity argument is a restrictive availability snapshot
for this decision, supplied by the single owner. Zero/insufficient availability
closes that origin/endpoint without reservations, splitting or retry. It is not
a rate-limit capability, nor proof that external physical pools were reserved.

Success atomically reserves logical costs and records one physical reservation
on the existing shared Q job credit. Fanout is sequential per job. Each opaque
`DeliveryCandidate` has owned bounded wire, provenance, endpoint, witnesses,
cost and deadline; payload access returns copies, never operational authority.
Only one decision is made per origin/endpoint, including negative decisions.
Active members proceed without waiting for in-flight members at that endpoint;
a later Accepted cannot append messages or issue a second ticket.

`CommitDelivery` rechecks every witness/deadline/fault and consumes the one-use
C.3 ticket, lending its lifetime. It is still NOT a SendIntent. M2.4/M2.6 must
atomically bind actual physical rate/output reservations and apply dedup/loop
checks before any real transmission. This package implements none of those
missing gates, and accepting a capacity snapshot does not replace them.

`ResolveDelivery` attests final wire ownership return plus NotSent, Attempted or
Uncertain. There is deliberately no Response Accepted result. NotSent refunds
outstanding costs once; Attempted/Uncertain consume them once, independent of
UDP success. A pre-commit ticket cannot attest a send attempt. Duplicate results
are idempotent while resident; contradictions fault the whole owner. Cancel,
expiry and global fault immediately remove authority, but cannot reclaim a
committed borrow before return. Reserved invalid tickets refund incrementally.
Recovery after fault requires a fresh owner after controlled teardown.

`SubscriberResponseAccounting` returns logical reserved/consumed values;
`ResponseStatistics` reports resident counts/bytes, physical costs and a
saturation flag. Physical cumulative metrics saturate; per-request admission
checks remain bounded by Rp/Rb. Search `Statistics.Work` includes Response job
credits; Response borrowed storage has its separate counter. These are C.3
structural/request accounts, not the final global C.4 or M2.4 accounting engine.

## Hold storage handoff and chronological promotion

Association readiness and storage ownership are distinct. Pending associations
await Accepted; ready associations without a Q job still occupy hold storage.
An origin is charged to H/hD while it has pending associations or retains its raw without Q,
including terminal storage awaiting bounded reclamation. A physical-search link occupies hW/bW while it has pending
references or any retained references without Q. Terminal unlinks release their
references once. Mixed pending/ready origins can occupy both H and Q: granting Q
releases only the ready branches, never the remaining pending storage charges.

The credit bit is the single atomic handoff point under the single-owner model.
Global/device charge changes in O(1); physical charges are derived at admission
from compact link counts and that same bit, avoiding stale cached counters and
any O(P) release inside a cleanup primitive. Admission sums at most R links per
pertinent physical search, O(W*R) in the worst case, with no persistent new slab.
These are storage limits, not subscriber packet/byte consumption or rate grants.

After the association pass, a bottom-up tournament selects the smallest original
ingress sequence among ready origins lacking Q. It skips non-ready origins and
is independent of slab slot reuse. The 2R uint16 nodes remain inline (four bytes per batch); node values encode
slot+1, zero means absent. Batch metadata now also records a revision, deadline
and observed grant sequence, within the approved cursor allowance.
Each cleanup primitive rebuilds one node, grants one Q, or repairs one ancestor.
A rebuild costs 2R-1 steps; each grant/repair costs at most 1+ceil(log2(2R)) steps.
No primitive scans/sorts an unbounded secondary list. Four augmented rings cover
quiescent cleanup; external events mark work without resetting an active cursor.
No intentional aggregation delay, renewed deadline or new Q bank is introduced.
The selection index is cleanup scratch inside owned fixed records, not authority;
all delivery witness/deadline/fault checks still apply before commit.

## Freshness during observed events (FIX2)

The index includes both ready and dirty potential origins without Q. A first
Search outcome marks only origins linked to that exact physical; a first Cancel
marks only origins referencing that subscriber. Each public event visits at
most R links/cells and repairs affected paths in O(R log R) worst case, outside
cleanup primitives. Duplicates and ReturnTX do not invalidate readiness. New
admission repairs its own leaf; it cannot add authority to earlier snapshots.

Every normal association row pass captures its batch revision and minimum end.
A stable complete pass certifies readiness. An older dirty minimum encountered
during rebuild/repair is reconciled one association per cleanup primitive before
any new grant. An event during that scan changes revision but never resets the
scan cursor; its full pass finishes, and the index selects what must be rescanned.
A deadline reached during a pass invalidates that certificate too. Before grant,
now must precede the certified minimum deadline. Clock movement before that
boundary does not invalidate the index. Fault always blocks new grants.

The original ingress sequence chooses each new Q grant among ready/potential
origins. The observed owner call sequence records when a job acquired Q; delivery
selection preserves that order, using ingress sequence to break ties within one
call. A later Accepted therefore cannot retroactively move ahead of a job already
granted before it; it does take priority over newer origins for subsequent grants.
This metadata is scheduling order, never proof or permission to transmit.

No reset-per-event or new queue is used. A fixed snapshot has at most P physical
outcomes, P cancellations and P distinct deadlines: a conservative lifetime bound
is 3P+2 reconciliation passes, each P association steps plus completion/repair.
Newer origins cannot invalidate/reinsert ahead of an older snapshot; repeated
irrelevant calls and sub-deadline Tick changes cannot starve its reconciliation.
With no further relevant events, a single interrupted pass plus at most R fresh
passes suffice. The cleanup allowance is four conservative worst-case rings
32R+4RP+17Q, not a new cap or Advance-frequency limit. Each primitive stays O(1)
and each Advance at most32 primitives. No real-time latency or fairness across
Search/Response is guaranteed if Q stays occupied or the owner stops advancing;
individual expiry remains authoritative. Correctness requires no M2.6 event barrier.
