# ADR-0005: Versioned JSON configuration

Status: Accepted design; internal configuration package implemented, CLI pending.
Date: 2026-12-01

## Context

Operational configuration must be explicit, auditable, and separate from public
source code. Invalid configuration must not broaden network access.

## Decision

Use versioned JSON with strict validation, unknown-field rejection, default-deny
policies, and explicit interfaces/devices. Plan --config and --check-config;
exclude hot reload from the first version. Keep operational files outside Git.

## Consequences

Configuration errors must fail before network side effects. Changes require a
controlled lifecycle. The initial schema is implemented; migration rules and
runtime address-change behavior still need specification. Public examples must
use synthetic data; neither owner credentials nor personal-brain are
configuration requirements of the relay.

## Implementation status

The internal config package implements schema v1 with a bounded JSON reader,
strict key/type/Unicode checks, finite limits, static IPv4 and device validation,
and default-deny semantics. Decoder byte/depth ceilings are internal constants,
not JSON settings. The synthetic configs/example.json is checked automatically.
Accepted configuration does not grant runtime traffic authorization.

Unit tests, race detection, coverage, decoder/validator fuzzing, and allocation
benchmarks have been run with Go 1.27.4 on macOS ARM64. Coverage measurements
are revision-specific; coverage and fuzzing do not prove all-input correctness.
Go 1.26 compatibility remains unverified. Linux ARM64 tests have only been
cross-compiled, not executed. No new network or hardware tests have been run.

There is no CLI, executable relay, or runtime host verification yet. Config
validation performs no DNS resolution, interface inspection, port availability
check, or network IO. The accepted architectural decision above is unchanged.

## M1 consolidation (2026-12-02)

The original strict JSON decision is unchanged. The subsequent approved schema
uses explicit directional settings, finite defaults and no unknown fields.
The [complete JSON v1 reference](../configuration.md) now records all fields and
cross-field rules. The approved MX/pending margin is 1000 ms; query ports are
1024..65535 excluding 1900 and pertinent conflicts.
A later separate [preflight decision](ADR-0009-semantic-preflight.md) checks useful
SSDP witnesses without changing Decode/Validate acceptance. Formal validity,
feasibility and runtime authorization remain separate. No CLI is implemented.

## M1.5-C.2 compatibility verification (2026-12-02)

The earlier Go 1.26 compatibility gap is closed for the current pure config
package. Go 1.26.0 and Go 1.27.4 pass local build, vet, unit/race tests and coverage
on macOS ARM64. Configuration fuzz targets pass short Go 1.26.0 compatibility
smoke campaigns; previous extended fuzzing and benchmarks remain Go 1.27.4
evidence. Linux ARM64 tests cross-compile with both versions but are not executed.
No host readiness, operational relay or new hardware/network verification is
claimed. Future implementations must repeat minimum-version checks.
