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
send. The accounted model below applies pure admission/rate/output gates.
The future coordinator must bind them to dedup/loop checks and ClaimOnce before
an operational attempt. This package supplies no permissive substitute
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
operational binding and transport remain unimplemented. Pure M2.4 rate
accounting and NOTIFY-only deduplication are described below; binding its veto
to operational dispatch remains M2.6. Controlled resource accounting follows.
Synthetic tests do not establish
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
C.3 ticket, lending its lifetime. In the accounted model it hands off the rate
reservation made before publishing the ticket. It is still NOT a SendIntent.
M2.6 must bind operational dedup/loop checks and ClaimOnce before transmission;
a capacity snapshot is not proof of an external reservation or transport authority.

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
structural/request accounts. The C.4 controlled resource breakdown below is separate from the M2.4 temporal rate accounting described below.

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

## Controlled resource accounting and wake contract (C.4)

`Resources() (ResourceAccounting, error)` is a bounded value snapshot (now O(E)
with the M2.3 NOTIFY occupancy scan; the C.4 baseline calculation is O(1)).
`Capacity` describes configured envelopes, including lazy arrays not allocated
and the allowed external copies; `Usage` describes occupied counts, retained
wire/raw bytes, allocated slab capacity and a conservative retained-data upper
bound. `Statistics.CapacityCharge` retains its original C.2 meaning. None is a
heap/RSS measurement or operational output reservation. Arithmetic is checked.

For the verified ARM64 layouts, maximum C.2 slabs are 3465544 B and C.3 slabs
including proof backing are 29519320 B. A single immutable Plan has a 2097152 B
allowance (validated config envelope <=637635 B). Compact origins cost at most
159 B each, including their owned bounded interface string. Search origins are
bounded by P, Response origins/raw by R. Internal Search and Response wire share
ONE Q*B capacity. One external payload copy per Q adds Q*B; descriptors add48Q.
The M2.2 baseline scoped resident envelope is39485984 B, below45694976 B;
the M2.3 delta and cumulative bound are specified below.
Individual allowances remain independently binding: no global margin can excuse
an oversized association, endpoint, cursor, proof or ticket. Layout tests guard
all constants. This excludes allocator rounding, runtime/GC/stack/kernel memory,
unreachable garbage and startup Compile/preflight. It is not a process memory cap.

External retention is a caller obligation for M2.6: one owner/Plan, one payload
copy and one48 B descriptor per shared Q credit. The future lease registry must
have explicit backing capacity <=Q, without append growth beyond that envelope.
Search and Response share it. No unbounded history of ID, IngressRef, diagnostic
view, membership snapshot or payload copies may be retained. Release references
after resolution/controlled teardown before retiring an owner. Opaque handles
can keep the entire owner alive; IngressRef can retain raw. These are ordinary Go
references, with no new revocation/ownership mechanism. Extra queued metadata or
long-lived diagnostics require an explicit budget, not the unused global margin.

Runtime scratch excludes Compile/preflight startup and already charged resident
storage. A conservative live-graph proof uses B8192/M8/H64/L1024/D64/P1024:
semantic domain S49152 B (fixed structs, snapshot/header/opaque backings, typed
string clones and bounded parsing helpers); parsed batch domain E131072 B;
service arrays/helpers G262144 B. A semantic domain's allocation-site sum is
38196 B; a parsed domain's sum is55296 B. Opaque headers alias snapshot strings.
At most D candidate domains, M prepared-output domains, four nested semantic
domains, three parser domains and (D+M+8)B wire bytes can coexist, plus G+B.
Thus M2.2 runtime scratch <=(D+M+4)S+3E+(D+M+8)B+G+B=5054464 B <8388608 B;
M2.3 adds the fixed allowance described below.
The wire term conservatively includes all Search groups, prepared output and
encode/Compose/Payload/final-copy overlap. G covers service arrays, growable
candidate/issue/group/proof/ID backings and fixed witness/metadata helpers.
All loop outputs retained by a caller frame are counted; unreachable earlier
iteration garbage is not live scratch. Response paths have <=M candidates from
one source device. ObserveResponse's arrays are transient; only raw/proofs are
transferred to resident slabs. Reevaluate reuses resident raw. PreparedMessage
retains its Candidate during the synchronous call only; no such graph escapes
into Engine state. Commit/Resolve/Advance/hooks allocate no proportional backing.
Tests/overlays check layout, growth capacities and maximum synthetic input graphs;
B/op or TotalAlloc are not used as peak-memory proofs. Independent review must
recheck this proof when parser/semantic/egress allocation sites change.

`Wake() (WakeView, error)` reads at the last observed Tick without advancing time
or sequence. It explicitly scans <=P+W+Q primary records and adds no index,
allocation proportional to occupancy, timer or goroutine. `HasDeadline` gives
the earliest future exclusive subscriber/physical/reserved-ticket deadline.
Response association deadlines are minima of pinned subscriber/physical ends;
no secondary association scan is hidden. Fault suppresses future logical wakes,
while cleanup and external returns remain required. Recompute after each event.

M2.6 must process already owned work, apply its operational gates, and drain
`Progress.Runnable` with repeated Advance at a FIXED Tick. K32 is per-call work,
not a frequency restriction. `QueuedWork` is unsealed Search work;
`ResponseWork` is conservative unborrowed jobs/reserved tickets, not a promise of
a new ticket. `AwaitingOutcome` covers unresolved Search outcomes; `BlockedTX`
also includes borrowed Response tickets. Track outstanding tickets explicitly.
When no immediate operation can progress, wait for an external event or the
reported deadline. At that deadline call Advance and drain at that same Tick.
Do not busy-loop NextDelivery or interpret a flag as permission to transmit.
A truly empty owner does not rearm cleanup merely because Tick increases.
Existing sweeps continue; terminal/pinned resources are not treated as empty.
The conservative quiescent bound remains8606720 primitive steps at maximum
capacity, <=268960 full quantum, excluding waits for external facts and real-time
latency. No cursor reset, new scheduling fairness guarantee or TX completion is
introduced. Idle sweep cost, initial slab allocation and fanout O(E^2) remain
separate performance backlog, with independent oracle consolidation in M2.7.

## M2.3: NOTIFY deduplication

The approved M2.3-B refinement interprets the bounded history requirement in
functional specification §6 and ADR-0003 as M2.2 work lifecycle identities plus
NOTIFY history. Specification §6 and ADR-0003 now reflect that decision. There is no
Search/Response WorkGuard bank, cross-ingress temporal suppression, or EchoTx
view. WoL is independent. Exact local echoes are already rejected by D2; a
source-rewritten reflection cannot reliably be distinguished from legitimate
traffic. Actual anti-loop behavior remains an M3/M5 gate, not a local test result.

`ReserveNotify(Tick, Metadata, raw)` is a closed Evaluate→Prepare→Compose boundary.
It returns one owned payload, Plan-derived endpoint and opaque `NotifyLease`.
The cache retains no Candidate, IngressRef, PreparedMessage, raw or wire. A
reservation is an abstract model operation, not operational send permission.
Caller copies and references must be bounded and released; M2.6 must apply the
single Q registry and ClaimOnce before any actual transmission. At most one
external payload copy per shared Q credit is allowed by the future binder.

The 48-byte key contains SHA-256 digest32, recipient IPv4/port, wire length, and
exact device/protocol/kind/subtype/route/ingress-side/egress-side/version bytes.
Plan and owner are implicit. Device source UDP port is validated nonzero by D2
but excluded from identity. The hash is SHA256(ASCII
`cerbix-relay:ssdp:wire:v1` || u32 big-endian wire length || exact filtered wire).
No semantic normalization or payload marker is added. Only the digest is
probabilistic; collision can cause false denial, never authority. Digests are
not logged. Egress values/order and the existing serializer remain unchanged.

### NOTIFY lifecycle

- Reserve: expiry is reservation Tick plus configured dedup window Δ. Identical
  operations may coexist before the first Accepted, within the metadata cap.
- `DispatchNotify`: one-use handoff; requires Tick strictly before expiry and
  rechecks already confirmed history. It borrows storage abstractly without
  proving a syscall. Already completed handoffs are not reordered retroactively.
- `ObserveNotifyOutcome`: uses Search `SendOutcome` causal validation. Only
  Accepted with known attempt Tick creates history, ending at attempt Tick+Δ.
  Late outcomes never restart the window at observation time. No sliding TTL.
- `ReturnNotifyTX`: independent storage return, not an outcome or refund. Pins
  remain until both outcome and return are known. Expired pinned history is a
  miss and still occupies storage. FailedSend/Indeterminate/NotSent create no
  confirmed history. No Accepted is invented for Response DeliveryAttempted.
- `CancelNotify` cancels a reservation; after handoff it cannot attest NotSent or
  return, erase a genuine history, or create another dispatch opportunity.
- `TeardownNotify` attests final return and records Indeterminate if an outcome
  is missing. Resident contradictions latch the SAME irreversible global fault
  as M2.2, immediately denying all new Search/Response/NOTIFY authorities.
  Reconciliation and return remain possible. Post-handoff deadline overflow
  preserves facts and pinning, fails closed and latches fault.

E is one bank of configured records (1..4096), no live eviction. Unfinished
metadata are capped at min(E,Q), a storage mirror, NOT another Q bank. The cache
never acquires or releases M2.2 Q credits. History-only records do not count as
unfinished. Full is atomic and may persist until cleanup or external return.
No automatic retry, no E≥Q schema constraint. E-full cannot block the
Search→Accepted→Response chain by introducing a second required cache resource.
Pure M2.4 supplies global admission and rate reservations/refunds. Operational
Q and coordination remain M2.6 obligations; no fairness guarantee is added.
A NOTIFY legitimately retransmitted within Δ after Accepted
can be suppressed; this accepted interoperability risk requires M5 calibration.

### Resources, cleanup and wake

Record112 B, bucket heads int32[C], C=pow2ceil(2E), intrusive doubly linked chains
and free list; lookup is worst-case O(E), unlink/free O(1). No growing map.
Records/heads are allocated lazily at the first eligible NOTIFY, with exact
len/cap, and retained after drain. Root112 B plus integration16 B plus future
registry header24 B fit the approved combined256 B envelope. Future registry
backing24min(E,Q) is CAPACITY only, not implemented or measured storage.
Maximum delta112E+4C+256+24min(E,Q)=494848 B; consolidated resident envelope
39980832 B within45694976. Additional scratch4096 B, runtime total5058560 B
within8388608. These controlled-data bounds exclude GC garbage, allocator,
stack/runtime and RSS. Compile/preflight startup remain separate. Existing
`Statistics.CapacityCharge` retains its C.2 meaning.

`Resources` now scans at most E records and separates configured NotifySlabs/
NotifyRegistry from allocated slabs and Notify occupancy (records, reservations,
valid history, pins, recoverable, awaiting outcome). The predicates overlap:
history may be pinned. `Progress.AwaitingOutcome` retains its Search meaning.
`Progress.BlockedTX` includes NOTIFY pins; `ResponseWork` remains conservative.

One K32 quantum interleaves Legacy and NOTIFY using a persistent outer turn;
Legacy uses a separate C.2/C.3 turn. A NOTIFY step visits one slot, adjusts at
most two links and never mutates Q, membership, tickets or Legacy sweeps. New
pertinent facts arm one E-slot sweep WITHOUT resetting the cursor. Even an
already visited slot is reached within the next full ring. No-op/hit does not
rearm. Pinned records do not cause perpetual Runnable. Clock movement arms only
resident domains; empty drained slabs stay idle. Public events can rearm work;
the quiescent bound starts after the last pertinent event, not under perpetual
mutation. At fixed Tick, executable domains cannot starve each other.

Legacy8606720 + E≤8610816 primitive visits, at most269088 full quanta, without
additional cache→Legacy cleanup mutations. Notify unlink has no later parent
pass. The three constant-bound Legacy phase transitions are not slot visits.
Wake scans at most P+Wphysical+Q+E≤6272 records, adding future reservation and
Accepted-history deadlines, not imaginary deadlines for missing outcomes or
returns. Observe a deadline with Advance, drain Runnable at that Tick, then
wait for a future deadline/external fact. Do not busy-loop NextDelivery or
interpret ResponseWork as a new available ticket.

M2.6 must implement the operational lease registry, shared-Q gate, ClaimOnce,
worker cancellation, bounded retention, actual fact binding and teardown. M3
attests origin/route/interfaces and outcomes; M4 constrains topology/firewall;
M5 verifies ThinQ/DIAL, local/reflected traffic and performance/RSS on hardware.
No worker, socket, timer, operational AttemptStarted or scheduler is
implemented here; the pure limiter is described below. The pure M2.3
implementation is committed as
`ea881e2be3582545ea7e6c178afbd68e63624e53`, independently reviewed and closed.
M2 remains in progress; M2.4 is complete in the pure model and the next phase is
M2.5 Scheduler WoL. M2.5/M2.6/M2.7 have not started; checkpoint D is not proposed.

The full `NotifyReservation` and its Endpoint are immediate call results, not
objects for an unbounded retained job history. The future binder may retain only
its bounded lease/payload descriptor (24+24 B), with fixed endpoint bindings
shared from its Plan setup. The temporary Endpoint view is part of call scratch,
not an additional per-credit resident endpoint array. No such binder/registry
or external-retention enforcement is implemented by this cache.

### Scratch clarification (NR-01)

The positive NOTIFY path has one pertinent device and at most five semantic
S domains and three parser domains. This is not a one-message/one-Issue bound
for every input carrying NotifyIngress metadata: up to eight syntactically valid
Response messages can parse on that role, yielding eight denied Issues and zero
Candidate/cache. The negative path is already covered by the approved parser/G
allowances. The independent allocation-site/liveness review and
`TestIndependentNotifyNegativeParserDomains` establish that distinction.
The earlier local scratch proof is preserved; its one-Issue premise is superseded
by this additive correction. New fixed scratch is 3684≤4096 B, with cumulative
runtime scratch5058560≤8388608 B. This is a structural live-data bound, not RSS,
TotalAlloc or a runtime high-water measurement. Startup remains separate.

### Binding M2.6 contract (NR-02)

The binder MUST privately acquire the authentic lease, exact authorized wire
and Plan-derived endpoint from the call-scoped NotifyReservation as one
non-substitutable association. No payload mutation after acquisition and no
re-pairing between lease, payload and endpoint is allowed. A fingerprint, a
cache miss or arbitrary externally supplied bytes cannot reconstruct authority.
ClaimOnce MUST consume that SAME association before any operational attempt.

Use a bounded registry, at most one payload copy per SHARED Q credit and no
unlimited retention of handles, views or results. Outcome and ReturnTX are
attested independent facts; ownership must be reconciled through resolution
and controlled teardown. Apply any operational deadline stricter than the
reservation without renewal, and respect irreversible global fault before the
actual attempt. A borrowed buffer is not itself permission to transmit.
M2.6 must add negative tests for mutation, re-pairing, replay, double ClaimOnce,
fault and exact ownership release. None of the binder is implemented here.
The 152+96=248≤256 B feasibility observation does NOT approve a future layout;
M2.6 must recount ALL coordinator/registry resources before claiming the bound.

The historical M2.3 scoped resident envelope is 39980832≤45694976 B and runtime scratch
5058560≤8388608 B: total 45039392≤54083584 B. Margins are 5714144 resident,
3330048 scratch and9044192 total bytes, not authority to increase any allowance.
Capacity, occupancy, actual backing, conditional external retention and startup
remain distinct. M2.7 must consolidate the independent oracles/probes, preserve
C1 copyConfig/F1 raw-copy backlog and recheck cumulative quality/budgets;
checkpoint D is due only after M2 completion. WoL scheduling remains M2.5.

## Accounted model (M2.4 completed)

`NewAccounted` creates one private rate Bank from the same immutable Plan.
Copies of Engine share that owner. There is no attach, reset or hot reload.
`New` remains the structural model for regressions and cannot produce Offers.
Every legacy Search/Response/Notify entry point on an accounted owner uses the
same admission, reservation and settlement hooks as the Offer paths.

Pre-parser globals are separate by attested ingress role and charged even for
malformed/truncated input. D2 precedes client/device scope creation. Search and
Wake use IPv4 identity without UDP ports. Response admission charges each
eligible message once, before hold; reevaluation never repeats that charge.
Notify history hits still pay admission. E remains independent from pending.
Temporal egress uses packet buckets only; exact message/byte capacity and P7-R
logical-per-subscriber versus physical-union accounting remain mandatory.

The Bank owns the 16P subscriber-client links. A pin is committed with its new
subscriber and unpinned only at authoritative recycle. A terminal subscriber
still resident through witnesses keeps its pin. ClientForSubscriberAt is used
only after native identity, witness, membership and endpoint checks; its
ClientRef is temporary and never retained by jobs, tickets, Offers or bindings.

One 24Q WorkBinding table stores native class, full serial, slot, flags and a
Tick. Exact P/Q/E direct indices are reciprocal; Notify indices allocate lazily.
Native identity is authenticated before LeaseAt, while a Grant is authenticated
through Owns/Index before resolving its native work. Links are removed in the
same single-owner settlement when Bank retires its lease, before slot reuse.
No complete opaque lease is retained per work in addition to the ledger.

Offer/NotifyOffer are call-scoped private associations, not SendIntent or
transport permission. Repeated reads do not reserve again or copy wire storage.
NotifyOffer embeds an opaque Offer; replacing that value cannot pass the native
Notify lease/class/generation pairing checks. No constructor accepts arbitrary
raw, endpoint, index, fingerprint or rate lease. The M2.6 binder must still
acquire the authentic association privately, preserve exact immutable wire and
endpoint, enforce NR-02/ClaimOnce and the single external copy per shared Q.

Started and Closure are injected attestations, never simulated syscalls. A
Returned fact alone does not close future attempt authority. Uncertain without
Started/fence retains escrow, its binding and the native parent. Response
witness accounting remains pinned until reconciliation; Notify unfinished/pin
counts include that quarantine. NotSent cannot refund Rp/Rb after Started.
Coherent duplicates do not spend/refund twice; resident contradictions latch
R-01 before a new grant. Expiry/cancel/fault cannot free borrowed storage.

Rate hooks add no sweep/cursor and operate on at most three buckets. K32 and the
legacy quiescent visit bound remain; they are not latency guarantees. Wake can
include lazy Search token availability only for a Reserved work that can still
wait before expiry. Q/escrow blocked externally requires an external fact, not
polling. ResponseWork stays conservative: drain Runnable at fixed Tick and do
not busy-loop NextDelivery. Empty owners have no credit-refill polling timer.

Resources preserves CapacityCharge C.2 and separates rate envelope/usage. The
maximum M2.4 delta is 211720 resident bytes and 8192 scratch bytes; cumulative
40192552/45694976 resident and 5066752/8388608 runtime scratch. Allowances are
controlled-data bounds, not heap/RSS measurements. Startup is separate.
Private Wake accounting primitives cover sequence admission and individual
102-byte sends; scheduling, spacing and cooldown remain M2.5. Effective global
Q, operational lease registry, ClaimOnce and final transport gates remain
M2.6/M3. M2.4 is committed and independently reviewed; the binding prerequisites
below remain open before operational transmission.

### M2.4 remediation: bridge certificates and first fence

The direct int32 indices distinguish NeverReserved (-1), Live (>=0), and
Retired (-2). A negative value alone proves nothing: the current native
owner/serial/slot and its certificate must agree. While occupied, Search and
Notify reuse their otherwise inactive freelist word as the certificate; empty
slots use that word only for the freelist. A Response ticket uses its former
tail padding. There is no extra table, backing, serial or resident handle.

The first mismatch latches fault and rejects the operation before financial or
native ownership mutation. After fault, reconciliation can use the current
native identity, independent certificate, exact WorkBinding and LeaseAt; it
never restores the missing forward link to Live. Proven retirement marks both
sides Retired and clears the binding atomically. Authoritative recycle resets
the direct index before the native slot becomes free. If the certificate or
binding is also invalid, resources remain protected; no arbitrary reconstruction
or new authority is allowed. Fault is irreversible throughout reconciliation.

WorkBinding.stamp holds handoff time until a fact arrives, the FIRST fence
while Started is unknown, then the immutable actual attempt time after its
consistency has been checked. Later fences never slide the first limit.
Actual attempts after that fence fault before settlement/Active; earlier
attempts observed late remain valid. Equal Tick alone cannot establish real
ordering, so equality is allowed unless another fact (such as NotSent)
contradicts the attempt. Deadline exclusivity and dispatch bounds still apply.

Search/Notify retain their native dispatch time. A Response stores its commit
Tick losslessly in two uint32 words in the first two cells of the fixed
16-witness array, using existing padding regardless of witness count. These
words are ticket metadata, independent of witness masks, costs and release;
they survive until the whole ticket is cleared. Witness32 and ticket688 remain
unchanged. No timestamp or serial domain is shortened and no unsafe is used.
All statements concern the pure model; ClaimOnce and truthful transport facts
remain M2.6/M3 obligations, with no operational send permission added here.

### Deadline consistency and prudential settlement

An authentic Started or outcome AttemptKnown at/after the exclusive native end
uses the same `rateExpiredAttempt` path: authenticate the reciprocal bridge,
latch fault, apply Spent, then complete only already-attested native facts.
This records accounting evidence of a real attestation, not a synthesized
Started/Accepted, timestamp or syscall. No Active/history is published.
First fence and validated actualAt are unchanged. NotSent cannot refund this
resident paid ledger or Rp/Rb; post-refund contradiction records an unfunded
correction once, without debiting other buckets. Return/outcome remain independent.
If Response Uncertain+Returned preceded the attestation, completion can release
witnesses/Q without another event; otherwise borrowed/unresolved parents stay.
An expired dispatch request without an attempt attestation simply denies and
does not automatically fault. This does not resolve O-R3-1 below.

### Internal entry points and resource envelope

`NewAccounted(policy.Plan) (Engine, error)` and `New` share the native lifecycle.
The implemented call-scoped entry points are:

```go
func (e Engine) SearchOffer(now Tick, a SearchAttempt) (Offer, error)
func (e Engine) DeliveryOffer(now Tick, d DeliveryCandidate) (Offer, error)
func (e Engine) ReserveNotifyAccounted(now Tick, m policy.Metadata, raw []byte) (NotifyOffer, error)
func (e Engine) DispatchNotifyOffer(now Tick, o NotifyOffer) error
func (e Engine) ObserveAttemptStarted(now Tick, g Grant, actualAt Tick) error
func (e Engine) ObserveAttemptClosure(now Tick, g Grant) error
```

These are Engine methods. Offer/NotifyOffer expose `Grant() Grant`; no public
constructor accepts arbitrary work, endpoint, payload or lease. ObserveOutcome,
ReturnTX, Teardown, ResolveDelivery and Notify counterparts retain their native
signatures and apply the same accounted hooks through legacy entry points.
Private Wake primitives cover admission per sequence and reservation per 102-byte
send, without scheduler/cooldown or operational handoff. Bank's full accounting
API is documented in [ratelimit](../ratelimit/README.md).

Sc/Sg denote configured Search client/global rates, Rd/Rg Response device/global
rates, including bursts. Pre Search/Wake uses 2Sc/2Sg; pre Query/Notify uses
2Rd/2Rg in separate role pools;
semantic Search Sc/Sg, Response/Notify Rd/Rg separately, WoL client/global/device.
Egress Rg is global and shared; Rd bounds client/device/two multicast scopes.
Search pays once per physical multicast, Response once per endpoint union,
Notify once per announcement, WoL once per standard send. Admission is never
refunded. Reservation/refund is independent of existing Q/P/E and P7-R budgets.
Full never evicts live debt, pins, membership or history; rate denial never
reopens a terminal Response endpoint or renews a Search deadline.

Verified allowance breakdown: client/device 156672, globals 264, ledger/binding 16384,
subscriber pins 16384, direct indices 20992, root 1024 B: delta 211720 B.
Actual backing plus root 211328 B; real root 632<=1024 B. Scoped cumulative resident
40192552<=45694976 B, runtime scratch 5066752<=8388608 B,
total 45259304<=54083584 B. The transaction block's conservative 1944<=2048 B
estimate is supported by Claude's independent 1928 B check: helper F2 frame 176 B
within its 192 B allowance, with the prior 1240+512 domains reused, not remeasured.
No allowance grows; no new raw copy or duplication of External48Q is introduced.
Capacity, occupancy, backing allocation and conditional caller retention are
distinct; startup, GC/allocator overhead, heap peaks and RSS are outside these bounds.
K32, 8610816 primitives, 269088 quanta and Wake 6272 visits remain structural
quiescent bounds, excluding external waits and without a latency guarantee.

### Binding follow-up before the M2.6 binder

**O-R3-1 remains open.** An authentic Started after the first fence but within
the deadline can latch irreversible fault without consuming escrow. A later
NotSent can refund the ledger with no correction. No new authority survives
the fault, but prudential settlement is not aligned with the F2 deadline path.
Before authorizing its operational binder, M2.6 MUST align all pertinent
fence-incompatible attestation paths: retain accounting evidence without
validating illicit timestamps, prevent incompatible refund and preserve one-use
correction, reconciliation, ownership and existing bounds. This closure makes
no claim that the behavior is fixed and implements no remediation.

**M24-R2-02 / O-R3-2:** retirement intentionally drops bounded historical facts.
A stale Grant gives no new authority or credit; a late event may not be recognized
as a historical contradiction. Native NotSent may be recorded after retirement
with fault already latched, without refund, Active or history (O-R3-2).
M2.6/M3 MUST preserve ownership and coherent attestations until reconciliation,
evaluate an explicit Stale result without authority, and define the binder's
late-event contract. No unbounded historical detection, tombstone or additional
registry is approved by this document.

M2.6 also requires ClaimOnce over the same authentic immutable lease/wire/endpoint
association (NR-02), no re-pairing or authority from hash, one operational Q,
bounded registry with all coordinator resources recounted, and coordinated
RetryAt/Wake. Drain Runnable at a fixed Tick; ResponseWork alone is no promise
of a new ticket. No operational ClaimOnce/binder is implemented now.
M2.7 retains O3 (extend accounted fuzz beyond Search), prior copyConfig/raw-copy
and oracle/probe consolidation backlog. M3 must attest real Started/outcome/
return/fence and Linux origin/binding. M5 must calibrate rates, starvation,
ThinQ/DIAL compatibility and Raspberry Pi memory/performance.

### M2.4 closure and review provenance

Implementation commit `67ab6318ec47c77b8e122a94014c1333fa199bdd`: Codex implemented
M2.4; Claude independently reviewed this milestone through R3. M24-R-01 bridge
and M24-R-02 first-fence findings are resolved; M24-R-03 rational oracle is
permanent; M24-R2-01 deadline inconsistency is resolved by F2 and confirmed R3.
R3 concluded GO with zero Blocker/Major/Minor and the two observations above.
M24-R2-02 is an accepted future obligation. No general governance change follows.

### Pure Wake scheduler (M2.5 complete)

`AdmitWake` requires `NewAccounted` and authentic metadata accepted by the same
Plan's WoL policy. It owns one standard 102-byte wire per device sequence, accepts
standard/ThinQ input through policy, and never retains input raw or policy objects.
Only a published sequence consumes semantic admission; pre-admission is not refunded.
There is no WoL coalescing or new client pin. Sequences are bounded by
`L=min(wol_queue,D)`. The scheduler creates no socket, goroutine or timer.

The fixed one-second validity allowance F is independent of minimum spacing I.
The immutable exclusive sequence/attempt end is `t0+N*F+(N-1)*I`.
NextWake consumes one configured slot only when the rate lease, reciprocal binding,
identity and shared work credit commit together. Rate/Q/ledger denial terminates
remaining slots, even on the first attempt. NotSent or cancellation does not
restore a published slot. There is no retry or catch-up.

The call order is NextWake, HandoffWake, then private WakeOffer acquisition.
Handoff lends storage once; repeated Offer reads use the same association.
Outcome, actual Started, Returned and Closure are independent attestations.
Started and known outcomes anchor spacing/cooldown to actual time; NotSent anchors
only the next Due to its first observation. Unknown Indeterminate stops remaining
slots and may remain quarantined. The first fence supplies a prudential upper
bound without inventing Started; an existing upper cooldown is never shortened.
Authentic incompatible attempt evidence faults and is financially Spent without
validating its timestamp. This new Wake rule does not remediate SSDP O-R3-1.

Device debt survives sequence recycle. Busy persists while ownership or required
facts remain. Post-handoff overflow faults without dropping reconciliation.
IDs are owner/serial/slot authentic references; stale facts are harmless no-ops,
not historical contradiction detection. Never/Live/Retired and reciprocal
certificates protect the existing Bank/WorkBinding bridge; no new Bank is added.

Wake credits use the existing shared work counter. Notify remains unchanged;
Q across all operational senders, ClaimOnce and NR-02 remain M2.6 obligations.
No Offer alone is sufficient operational authority. The future binder must keep
lease, exact wire and endpoint privately paired, with one external payload per Q.
ExternalPayload is `Q*max(B,102)` when WoL is enabled, replacing the existing term.

Cleanup has one K=32 quantum and persistent Legacy/Notify/Wake turns, with the
inner C2/C3 turn preserved. A Wake slot visit is O(1); a coalesced counted notice
can rearm existing Legacy cleanup after a Wake credit return. Time certification
never resets the cursor; callers drain Runnable at a fixed Tick. WakeWork can
mean already-owned work, not a new Offer. Borrow/outcome/fence waits require
external facts, not polling; isolated cooldown/refill does not schedule wakes.
The architecture envelope is 17,221,761 primitives / 538,181 quantum after the
last relevant fact at fixed Tick, with at most 6,336 Wake-view record visits.

The candidate Wake allowance is `256+16D+(224+4+24)L <= 17408` resident bytes,
including conditional future control handles, and 4096 scratch bytes. These are
controlled-data envelopes, not RSS, physical heap or latency measurements.
Runtime layout and proof diagnostics accompany the implementation report.
M25C-F1 remediation was accepted by the owner on Codex verification; the added
Claude R2 review was waived, not passed. Calibration, transient denial,
transport attestations and hardware interoperability remain M3/M5 work.

## M2.6: pure service coordinator

This section supersedes earlier statements that operational composition is wholly
future work. `NewCoordinator(Plan)` privately creates one accounted Engine. A
Coordinator is single-owner and not concurrency-safe; value copies share that
same owner. It creates no clock, timer, socket, goroutine or network activity.
The low-level Engine remains available for component tests; it is not exposed
through Coordinator and must not be used by a transport to bypass the binder.

### Ingress and dispatch

Use `AdmitSearch`, `ObserveResponse`, `Notify` and `AdmitWake` with explicit
monotone Tick and transport-attested policy.Metadata. The coordinator does not
invent origin, route, interface or endpoint evidence. The Plan remains the sole
source of policy and configuration. Search coalescing, hold, fanout P7-R, NOTIFY
history and Wake scheduling reuse their existing implementations.

`NextSearch`, `NextResponse(now, physicalCapacity)` and `NextWake` acquire native
work, its accounted handoff and a private registry entry in one owner call.
`Notify` privately acquires a reservation and defers the history recheck/handoff
to ClaimOnce. These calls return only an opaque `SendIntent`; no Offer, Grant,
Engine or arbitrary payload/endpoint constructor crosses this boundary.

`ClaimOnce(now, intent) (Dispatch, error)` validates owner, registry serial,
native generation, reciprocal WorkBinding/lease and current logical authority.
It returns an opaque48 B Dispatch with immutable payload string, intent identity
and exclusive deadline. Endpoint is derived from the same private registry entry,
not accepted from the caller. A copied intent cannot claim again. There is no API
for substituting wire/endpoint or pairing an external Offer with an intent.
NOTIFY wire is also checked against its native contextual key after provenance
has been authenticated; the fingerprint remains a veto, not authority.

Dispatch exposes `Payload() string`, `Endpoint() policy.Endpoint`, `Deadline() Tick`
and `Intent() SendIntent`, not mutable authoritative backing or replaceable
embedded fields. Endpoint is unavailable after registry retirement; no stale
packet can read a new occupant's endpoint. M3 must use that SAME opaque association,
send its bytes unchanged at most once, and not start at/after Deadline(). Claim
must be the final serialized gate immediately before an actual attempt, respecting
shutdown/fault. Byte conversion for a syscall belongs to bounded synchronous M3
scratch, not a second retained Q-sized payload pool. Retain at most Q Dispatch
values and release references after return; replace the call-scoped SendIntent
with Dispatch on claim rather than retaining a second handle history. Ingress
Admission/Searches receipts are call-scoped diagnostics, not another registry.
Arbitrary sends or dishonest facts
outside this API cannot be prevented by a pure package. The model cannot revoke
Go copies or attest a real syscall. This implements the NR-02/ClaimOnce boundary;
actual Linux binding/origin and truthful attestations remain M3 requirements.

### Independent completion facts

Report `Started(now, intent, actualAt)`, `Outcome(now, intent, SendOutcome)`,
`Returned(now, intent)` and `Closure(now, intent)` independently. Claim is NOT
Started. Accepted is not device delivery. Response Accepted only settles physical
accounting; it cannot create correlation/history authority. Returned does not
invent an outcome or fence. Unknown results can remain quarantined after return.
For Response the coordinator separates outcome from ownership, then uses the
existing native resolver when both permit resolution. Logical witness costs and
physical union costs remain unchanged. No automatic retry is introduced.

`Teardown` is an explicit transport attestation of final no-future-attempt and
storage return; a missing outcome stays conservatively Indeterminate. It is not
a generic cancellation signal. `CancelIntent` revokes only an unclaimed private
association. Because no buffer has been exposed, that owner can prove NotSent
without inventing a transport attempt. `Shutdown` prevents new claims, cancels
requests and revokes such unclaimed work; it does not fabricate return/fence or
outcome for claimed buffers. Keep reconciling claimed work after shutdown/fault.

`ErrStale` explicitly reports a retired registry identity; it grants no authority
or credit and does not detect historical contradictions. Zero/foreign references
are Reference errors. Coherent resident duplicates remain idempotent. No tombstone
is added; late-event observability limitations M24-R2-02/O-R3-2 remain normative.

O-R3-1 is resolved for SSDP Started AND OutcomeKnown: authentic attempt evidence
incompatible with the first fence now follows the prudential Spent path, just as
deadline-incompatible evidence does. Fault alone is no longer the only effect;
a subsequent NotSent cannot refund it. The resident registry keeps attempted
evidence even if Returned allowed the financial lease to retire before the native
outcome; in particular Response witnesses cannot then be refunded by NotSent.
That evidence is dropped only at registry retirement, not kept as a tombstone.
The timestamp is not published as temporal
authority, and the first fence/same-Tick rules and one-use correction persist.
Wake W7-R is preserved. M25C-F1 was accepted by the owner on Codex verification;
the additional Claude R2 review was waived, not passed.

### Shared capacity and progress

One Q-sized operational registry serves all four outbound classes. Notify credits
join native Search/Response/Wake work in `workUsed`; all admission, Response
promotion and Wake reservation gates check that same total. Credits remain held
until native ownership and accounting reconciliation permit retirement. There is
no new independent dispatch bank. E/history capacity is not Q authority.

`Advance` runs at most31 existing Engine cleanup primitives and one registry
reconciliation event. Engine cleanup primitives remain O(1); registry events can
invoke existing bounded public-event invalidation hooks O(R log R), separately
from that primitive cost. Cursors persist. Completion of an Engine sweep arms a
final registry pass so cancellation cannot strand an already visited association.
Notify credit release uses the existing coalesced credit notice, even without a
Wake slab. No new timer or polling is introduced. Drain Runnable at a FIXED Tick.
Wake/Progress include pending registry reconciliation; ResponseWork and WakeWork
can describe already-owned work, not an immediately obtainable send. With no
runnable work, wait for the reported deadline or a real completion/ingress event.

The Engine bound B=17221761 remains an Engine epoch bound, not an unchanged bound
for the composed coordinator. At fixed Tick, at most Q unclaimed revocations and
Q returned-credit notices can restart an Engine epoch; claimed pins cannot do so
without external facts. A deliberately loose finite bound on composed calls is
`(2Q+1)*ceil(B/31)+(2Q+2)*Q` (142807061 at Q128). Each call is bounded; this bound
is a structural termination argument, not a latency or Raspberry Pi measurement.
Wake still visits at most6336 Engine records plus constant registry state.

### Resource accounting

The new registry is charged separately; no existing individual allowance is
increased or hidden in another component. ARM64 layout gates on both supported
Go versions check record208 B, root72 B and SendIntent24 B. Exact backing is Q
records; allocated registry=72+208Q, including its slice header in the root.
Configured conservative registry capacity=128+224Q, at most28800 B, within the
new component ceiling32768 B and the unchanged global resident limit45694976 B.
Rate root adds one8 B Notify credit mirror within its existing1024 B allowance.
No duplicate Plan, Bank, WorkBinding, descriptor48Q or payload allowance is added.
The existing conditional future control terms are conservatively retained, not
claimed as measured implementations. Coordinator.Resources separates this registry
capacity/allocation, occupancy, Notify credits and combined work usage.

The prior40209960 B resident envelope plus28800 B gives40238760 B. Runtime scratch
is5070848+4096=5074944 B, total45313704 B within54083584 B (M2.6 figures; see M3.4-F2 below). The4096 B wrapper
allowance is separate from the existing component allowances; global scratch
remains8388608 B. Runtime composition delegates to the existing allocation sites.
Claim creates the one external immutable payload copy (string) and48 B descriptor
already budgeted per Q. The private Notify backing is dropped on claim; its
brief copy overlap is bounded by two datagrams and does not coexist with the
maximum semantic/correlation graph. Other classes privately alias native wire
until claim and expose only the immutable copy. Registry allocation is initialization state,
not per-ingress growth. Startup, garbage, runtime overhead and RSS stay separate.

## M2.7: final M2 gate remediation

**M27-F1 (registry retirement lag).** Some native completions (for example a Wake
recycled by its cleanup turn) release Q inside the Engine half of `Advance`, while
the matching registry record used to wait for the cursor (up to Q calls). During
that window an acquisition could report Full with a free Q credit, terminating a
Wake sequence or rejecting a charged NOTIFY. Every acquisition (`NextSearch`,
`NextResponse`, `NextWake`, `Notify`) now runs one bounded O(Q) pass of the existing
`retire` path before deciding Full. It does not add a new completion predicate. Live,
borrowed, quarantined or unreconciled records stay resident. Genuine saturation
is unchanged: Full still terminates the remaining Wake sequence, and Notify still
checks `workUsed` against Q. Draining `Advance` before acquisition is recommended
but no longer required for correctness. The test oracle counts *live* records
against `workUsed` (an independent class-specific predicate). It also requires that
completed-resident records do not survive a drain. The original crasher is a
permanent `FuzzCoordinatorLifecycle` seed, and Wake/Notify have deterministic regressions.

**M27-F3 (attempt before claim).** ClaimOnce now retains its full claim Tick inside
the existing 208 B record padding (layout unchanged). Authentic `Started` or known
outcome evidence with `actualAt < claimTick` is contradictory transport evidence.
It is retained financially through the prudential expired-attempt path (no refund,
including after a prior NotSent, with one-use correction) and faults the coordinator.
It is never promoted to valid time. Reconciliation through Teardown/Closure remains available.

M27-F2 (one honest late attempt fail-closes the daemon) is consistent with the
approved fail-closed model and is an M3 design obligation, not an M2 defect.

## M3.2: read-only fault observation

`Coordinator.Faulted()` reports the global fail-closed fault. It reads only
the existing flag, grants no authority, advances no Tick and cannot clear a
fault. Before it existed, a runtime could infer a fault only from ambiguous
`Lifecycle` errors. The runtime (`internal/relay`) uses it to stop operational
traffic, reconcile and exit non-zero. No other service contract changed.

## M3.4-F2: cleanup fixed point and Wake isolation

Proposed in [ADR-0010](../../docs/adr/ADR-0010-cleanup-convergence-wake-isolation.md);
pending owner acceptance.

**Epoch.** `pending.epoch` is bumped by every public operation (`begin`), by
`dirty()`, by every mutating cleanup primitive (state, credit, free, unlink,
promotion, `nextDeadline` change) and by Notify/Wake state changes. `Advance`
uses `observe()`, which does not bump. The legacy ring is dormant after P+P+E
consecutive non-mutating primitives with an unchanged epoch (`legacyMark`,
`legacyCalm`); the Response domain after a full pass from (phase 0, cursor 0)
to the end of phase 4 with an unchanged epoch (`passMark`, `quiet`). Dormancy
only shortens work inside the existing allowance; any epoch change wakes the
domain. `fullAllowance` is a test seam that disables dormancy and is the
reference model of `TestCleanupFixedPointMatchesFullAllowance` (identical
observable state after every drain, 12 seeds × 160 operations). A confirming
drain costs at most two passes (`TestCleanupFixedPointPassBound`).

**Wake output.** `ratelimit.Catalog.WakeOutput` adds global bucket 11 and device
bucket 6. Wake output charges only these; `OutputGlobal` (`responses_global`) is
SSDP only. Specs come from `wakeOutputSpecs` (see ADR-0010); a disabled plan
keeps an inert `{1,1}`.

**Reserve.** `wakeReserve = min(wol_queue, devices, Q−1)` with WoL enabled.
`ssdpWorkFree() = Q − workUsed − max(0, reserve − wake.credits)` gates SSDP
admission, Response grants and Notify; the registry `vacant(wake)` and the bank
`Limits.Protected` apply the same shortfall to records and leases. Wake may use
the whole of Q; nothing is evicted. Each Wake sequence holds at most one credit,
record and lease at a time.

**Terminations.** `WakeTerminations{Completed, Deadline, OutputBudget, Capacity,
UnknownAttempt, Cancelled, Fault}` counts each sequence once, when its record is
freed; the first `stop(why)` reason wins. A NextWake rate reservation error is
Capacity when the budget was available, Fault on fault, otherwise OutputBudget.

**Resources.** `responseState` 360 B, `pending` 440 B (the +80 B is within the
existing Notify 256 B root allowance, so the pending base term stays 328), rate
device term 168 B per device and globals 12×24 B. Wake-level cumulative resident
40211536 B; plus registry 28800 B gives 40240336 B (previously 40238760 B);
runtime scratch 5074944 B; total 45315280 B within 54083584 B. Global allowances
are unchanged.
