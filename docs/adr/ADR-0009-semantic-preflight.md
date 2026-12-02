# ADR-0009: Static semantic configuration feasibility

Status: Accepted; pure preflight implemented, application integration pending.
Date: 2026-12-02

## Context

The original JSON decision established formal/static configuration validity.
M1 demonstrated that valid positive parser limits and lexical target allowlists
can still describe no useful SSDP exchange. This is a separate concern from
message authorization, device authenticity, host readiness and interoperability.
Later accepted refinements require exact joint coverage, same-device Search/
Response dependencies and an explicit fail-closed application gate.

## Decision

Consolidate the approved decisions D1–D9 and their D4-R/D5-R/D8-R refinements:

1. Keep a pure internal/preflight package depending on config/ssdp/wol. Preserve
   the JSON schema and the existing Decode/Validate contract.
2. Map all four SSDP limits by name without defaults/clamps; map profiles explicitly.
3. Evaluate every active target/device/subtype capability; never silently drop a
   failed obligation to allow another one to start.
4. Inventory Q for ST, R only concrete ST, N for NT×NTS and W for relevant WoL.
   Concrete Q/R require both witnesses; Q(all) needs a feasible concrete R from
   the same device, without universal authorization or a prescribed packet fanout.
5. Use exact joint witness budgets per revision and authorized endpoint. Store
   factors rather than a Cartesian matrix; report missing coverage numerically.
6. Require at least one joint cell per capability, not all revisions/endpoints.
   Preserve inert/default-deny configurations and semantic warnings for dormant data.
7. Static capacity is not runtime delivery or accounting. Runtime limiter budgets,
   scheduler/correlation and egress policy remain separately reviewed work.
8. Return an opaque owned Assessment and deterministic sanitized diagnostics.
   PassesGate rejects zero/incomplete/incoherent/failed results. Unexpected internal
   failures return zero Assessment plus Internal, never partial success.
9. Reuse existing parser/semantic/LOCATION/WoL APIs for bounded private witnesses;
   do not introduce a parallel protocol grammar or expose ready-to-forward wire data.

[Preflight documentation](../preflight.md) specifies the APIs, factors, scope
hierarchy, failure categories and finite bounds. This ADR records already approved
evolution; it does not add a new protocol exception or runtime permission.

## Consequences

A formally accepted configuration can deliberately fail the separate gate:
invalid active targets, orphan all, impossible Q/R paths or insufficient joint
budgets are blocking. Reduced coverage alone is nonblocking when every active
capability still has a witness. Device/protocol failures remain visible globally.

A future caller must check Analyze error and PassesGate before subsequent host
and runtime prerequisites; no caller exists yet. Configuration mutation requires
new analysis. Static capability counts are not network transmissions. Pure local
tests and synthetic witnesses do not establish Raspberry Pi performance, LG/DIAL
interoperability or representation of real concatenated datagrams.
