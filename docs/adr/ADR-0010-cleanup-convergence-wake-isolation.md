# ADR-0010: Cleanup convergence and Wake resource isolation

Status: Accepted by the owner (M3.4-F2, commit 53e908a); M3 technically closed.
Date: 2026-12-06

## Context

The M3.4-F load findings showed two issues. First, the bounded cleanup sweep
(ADR-0007 test strategy, service contract M2.4–M2.7) is still re-scanned up to its
worst-case allowance after the state has stopped changing: CPU cost grows with
`pending_total` even at idle. Second, Wake and SSDP shared two finite resources:
the global SSDP output budget (`limits.responses_global`) and the native work /
registry / rate-lease capacity `limits.ssdp_queue`. Sustained SSDP traffic could
therefore terminate a Wake sequence. Lossless UDP is not a goal, and Wake must
remain finite and non-retrying.

## Decision

1. **Fixed-point cleanup.** Every mutation that can enable further reconciliation
   (public operations, `dirty`, every mutating cleanup primitive, promotions,
   deadline changes, Notify and Wake state changes) bumps a private epoch.
   `Advance` observes without bumping. A cleanup domain becomes dormant only after
   a complete, unchanged pass: the legacy ring after P+P+E consecutive non-mutating
   primitives, the Response domain after a pass from its origin to the end of its
   last scan phase, both with an unchanged epoch. Any epoch change wakes the
   domain while sweep allowance remains. The allowance, exclusive deadlines and the
   documented worst-case bound are unchanged; there is no threshold, scheduler,
   timer heap or dirty list. A test seam disables dormancy and serves as the
   reference model in differential tests.
2. **Dedicated Wake output budget.** Wake frames are charged only to two new
   rate buckets (aggregate and per device), never to `responses_global`. They are
   derived from existing WoL fields, without new JSON fields:
   per device `{ceil(send_count·1000/cooldown_ms) ≥ 1 frame/s, burst send_count}`;
   aggregate = per device × `min(wol_queue, devices)`. Within schema limits this
   is at most 2 frames/s, burst 3 per device and 128 frames/s, burst 192 overall.
   Leases, escrow, refunds and prudential charging are unchanged. The total
   egress bound of the process is `responses_global` (SSDP) plus the Wake
   aggregate; there is no unlimited Wake path.
3. **Protected capacity.** With WoL enabled, `wake_reserve = min(wol_queue,
   devices, ssdp_queue−1)` slots of `ssdp_queue` are kept free for Wake in native
   work, registry records and rate leases. SSDP may use only
   `ssdp_queue − used − max(0, reserve − wake_held)`; live SSDP work is never
   evicted, Wake may use the whole queue. Each Wake sequence holds at most one
   credit, record and lease at a time, so a valid plan cannot deny a concurrently
   admissible Wake for capacity because of SSDP.
4. **Validation.** When SSDP and WoL are both enabled, `limits.ssdp_queue` must
   exceed `min(wol_queue, len(devices))`; otherwise the configuration is rejected
   (`relation $.limits.ssdp_queue`). No protocol is silently disabled. Defaults
   (`ssdp_queue` 128, `wol_queue` 64, ≤ 64 devices) are valid and unchanged.
5. **Termination, not retry.** Wake scheduling is unchanged: a denied frame still
   terminates its sequence; no delayed retry or retry queue is added. Each
   terminated sequence is counted once by reason (completed, deadline,
   output_budget, capacity, unknown_attempt, cancelled, fault) in bounded
   counters, logged at powers of two and in the shutdown summary, without
   per-packet logs or identifiers.

## Consequences

- Idle and low-rate cleanup work stops at a verified fixed point instead of the
  allowance; dense workloads still use the full bound when state keeps changing.
- Wake is isolated from SSDP output and registry saturation; SSDP loses up to
  `wake_reserve` slots of concurrency when SSDP+WoL are both enabled.
- Configurations with SSDP+WoL and a small `ssdp_queue` that were accepted before
  are now rejected. The owner accepted this compatibility change; the schema
  version and defaults are unchanged and no protocol is silently disabled.
- Resource envelope grows by 16 B per response state and by the extra buckets
  (1560 B at 64 devices); the global allowances are unchanged.
- Correlation, transport, firewall and Raspberry Pi performance claims are
  unaffected; target-hardware measurements remain a separate gate.
