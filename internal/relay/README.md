# Runtime event loop (M3.2)

`internal/relay` connects the M3.1 Linux UDP transport to the M2
`service.Coordinator`. It adds no protocol policy, correlation, rate accounting
or scheduling: every decision stays in the Coordinator, and every byte on the
wire comes from a claimed `Dispatch`. The package is named `relay` so it does not
shadow the standard `runtime` package. There is no CLI, systemd unit, firewall or
production configuration here (see the executable and [deployment](../../docs/deployment.md)).

`Run(ctx, cfg, logger)` performs these steps in order:

1. `config.Validate`, then the static preflight gate (`PassesGate`, else `ErrPreflight`).
2. `transport.Topology`. An inert configuration opens no socket and starts no
   goroutine: Run logs once and waits for cancellation.
3. `policy.Compile`, then `service.NewCoordinator`, before any socket exists.
4. `transport.Open`, which is all-or-nothing.
5. The owner loop starts in the calling goroutine.

Run returns nil after cancellation. It returns an error (`ErrFault`, `ErrClock`,
`ErrReader`, `ErrQuiescence` or a wrapped setup error) when the process must exit
non-zero.

## Ownership (T1, T9)

The goroutine that calls Run is the only **owner**. It alone calls the
Coordinator, `Transport.Send` and `Transport.Close`. Readers never touch the
Coordinator. The transport has no reference to it, and no Engine is ever constructed.

Ingress maps directly to Coordinator calls:

| Ingress role | Coordinator call |
|---|---|
| SearchIngress | `AdmitSearch` |
| QueryIngress | `ObserveResponse` |
| NotifyIngress | `Notify`, then immediate dispatch |
| WakeIngress | `AdmitWake` |

Denials keep their service codes; they are counted and never bypassed.

## Dispatch lifecycle (T3, T4, T5, T7)

For each `SendIntent` obtained from `NextSearch`, `NextResponse`, `NextWake` or `Notify`:

1. `ClaimOnce(now)`.
   - On refusal, `CancelIntent` revokes the unclaimed intent (no buffer was exposed).
2. Exactly one `Transport.Send(Dispatch, sample)`.
   - Send reads `Endpoint()` first, before any retirement fact.
   - `sample` reads the clock immediately before the syscall; a reading at or past `Deadline()` aborts with NotSent.
3. Facts, at a fresh Tick:
   - `Started(AttemptAt)`, only when a syscall was attempted;
   - then `Outcome`, `Closure` and `Returned`.
   - `ErrStale` means the record has already retired, so the remaining facts are skipped.
   - If `Returned` fails, `Teardown` attests the final return.
4. The Dispatch is dropped.
   - It is never copied, resent or retried.
   - Started is never synthesized for NotSent.
   - AttemptAt is never adjusted.

Every claim completes synchronously, so at most one Dispatch exists at a time.
Accepted, FailedSend, Indeterminate and NotSent are passed through unchanged.

## Clock, timers and fairness (T2, T8)

- **Ticks.** They come from `time.Since(start)`, which is monotonic and never wall time.
- **Clock regression is fatal (`ErrClock`).** Facts for an in-flight dispatch are still reported. They use the last valid Tick; the anomalous reading is never reported as a time.
- **Each loop iteration:**
  1. Sample the Tick.
  2. Drain `Advance` at that fixed Tick until it is not Runnable. The drain is bounded by `maxDrain`; exceeding it is fatal.
  3. Dispatch work round-robin, one attempt per class per round: Search if `QueuedWork`, Response if `ResponseWork` (capacity: 1 datagram, `ssdp_messages`, `ssdp_datagram_bytes`), Wake if `WakeWork`. Repeat until a round makes no progress, draining again after each round.
  4. Arm the single timer at `Wake().Deadline`, or disarm it.
- **Blocking.** The loop then blocks on cancellation, a reader error, the timer, the topology ticker or one ingress datagram. Since M4.2 the only periodic wakeup is the 1-second topology check (`TopologyInterval`, F2). It, and an immediate check after an attempted send fails with ENODEV, ENXIO, ENETDOWN, EADDRNOTAVAIL or ENETUNREACH (after the outcome is recorded), stops the relay with `ErrTopologyChanged` on any interface change.
- **Fairness.**
  - Scheduled Wake slots, expirations and cleanup run in every iteration from the current Tick, so ingress load cannot starve them.
  - Readers block FIFO on the unbuffered handoff channel. A ready (blocked) reader is served before any reader that blocks after it, so no ingress socket can starve another. The order is not strict alternation: a reader whose goroutine is not yet blocked can be passed. The test bounds the wait of a ready reader at 2 × readers handoffs.

## Buffers, queues and resources

| Resource | Bound |
|---|---|
| Reader goroutines | One per ingress socket: at most 4 (client-ssdp, device-ssdp, device-query, client-wake); egress-only sockets have none |
| Other goroutines | None besides the caller (the owner) |
| Ingress buffers | The transport's per-socket buffer, borrowed without copying |
| Datagrams in flight | At most one per reader |
| Runtime queue | Zero capacity: the handoff channel is unbuffered |
| Backlog | Stays in the kernel socket buffer, which drops overflow (explicit drop policy) |
| Release channels | Capacity 1 per reader |
| Error channel | Capacity equal to the number of readers |
| Timers | One `time.Timer`, rearmed, and one 1-second topology `time.Ticker` |
| Dispatch | At most one live; the transport keeps one send scratch buffer |
| Counters | Fixed arrays indexed by closed codes |

A reader waits for the owner's release before calling `Receive` again. The
borrowed payload therefore cannot be overwritten while the Coordinator reads it,
and the Coordinator copies whatever it keeps.

## Shutdown and faults

- **Cancellation.** The loop returns, then shutdown proceeds:
  1. Close `stop`, so readers stop handing off.
  2. Disarm the timer.
  3. `Coordinator.Shutdown` revokes unclaimed work and cancels requests.
  4. Drain `Advance`.
  5. `Transport.Close` unblocks readers blocked in `Receive`.
  6. Wait for every reader.
  7. Log the counters.
  Shutdown is idempotent.
- **A global fault** (`Coordinator.Faulted`, a read-only accessor added for M3.2) stops the loop immediately: no further ingress or dispatch. Shutdown still reconciles, and Run returns `ErrFault`. The Coordinator is never reused.
- **A reader I/O error**, or an unexpected close before shutdown, is fatal (`ErrReader`).
- **Startup failures** leave nothing open:
  - configuration, preflight, compile and Coordinator errors happen before any socket exists;
  - `Open` closes any partial topology;
  - readers start only after `Open` succeeds.

## Observability

- Logs use `log/slog`:
  - startup (enabled capabilities and the reader count);
  - shutdown;
  - counter summaries.
- Transport rejections, service denials and non-Accepted outcomes are logged only when their counter reaches a power of two. Sustained invalid traffic therefore yields O(log n) lines.
- Wake sequence terminations (M3.4-F2) are counted once per sequence in seven fixed reasons (completed, deadline, output_budget, capacity, unknown_attempt, cancelled, fault), logged at powers of two (completed at Debug) and in one shutdown summary line. Ingress denials, sequence terminations and per-frame outcomes are separate counters.
- Kernel receive-queue drops (M4.2, F3) are kept per ingress role in a fixed array, logged when a role's total reaches a new power of two and in one shutdown summary line, separately from rejections, denials and outcomes.
- SSDP ingress denials distinguish `parse`, `semantic`, `policy` (including selectors/LOCATION), `correlation`, `rate-limit`, `egress`, and `metadata`; `full` remains resource saturation. A datagram without candidates reports its first static issue in deterministic message/device order. Mixed batches retain only eligible candidates; this is not a per-header audit log. Existing transport rejection and send-outcome logs distinguish kernel/transport failure from service rejection.
- Logs contain closed codes, class and role names, errno numbers and counts. They never contain payloads, addresses, MACs, ST/NT values or other header values.

## Tests

- **Portable tests** (`relay_test.go`) drive the real Coordinator through `run` with a fake clock, fake sockets that poison and overwrite one buffer per Receive, and a fake link that mirrors `Transport.Send`.
- **The Linux test** (`relay_linux_test.go`, `CERBIX_RELAY_NETTEST=1`) runs `Run` with real sockets. `testdata/netns.sh` provides a disposable namespace with veth pairs. Frames are injected and captured through `AF_PACKET`.

Remaining work for M5 (M4 is container-verified):

- privileges and capabilities on the target;
- the firewall on the target (the M4.2 guard is container-verified);
- interface lifecycle on the target (since M4.2 a topology change exits 1 and systemd readiness gates the restart);
- systemd on the target;
- Raspberry Pi timing;
- real device interoperability.
