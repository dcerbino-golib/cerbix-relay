# Pure SSDP pending lifecycle

`New(policy.Plan)` creates one logical owner with finite subscriber, physical
search and membership slots. Engine copies share that owner. Calls must be
serialized by the caller; there are no sockets, timers or operational goroutines.

`AdmitSearch(Tick, policy.Metadata, []byte)` is the only admission boundary.
It evaluates ingress using its own Plan, then creates the proof and prepared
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
for those missing gates and does not implement Response delivery.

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
`QueuedWork` independently reports unsealed work (not send permission). No
immediate work remains only after all three work indications are false.
In quiescent state, two complete cursor rings suffice to unlink expired
memberships and reclaim unborrowed parents. Existing cursors are not reset by
new events. Terminal linked records still occupy capacity until reclaimed.

P/Pc bound subscribers, W<=P physical records, J=P*D device memberships, and
one Q work bank covers Reserved through TX. Returning a TX does not create
another Q pool. Response work must later use this same bank, not a second Q.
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
Hold queues, Response correlation/fanout, global accounting, rate limiting,
deduplication and transport remain unimplemented. Synthetic tests do not establish
LG ThinQ/DIAL interoperability or Linux execution.
