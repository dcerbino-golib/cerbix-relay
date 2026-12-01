# ADR-0005: Versioned JSON configuration

Status: Accepted design; implementation has not started.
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
controlled lifecycle. The detailed schema, migration rules, and address-change
behavior still need specification. Public examples must use synthetic data;
neither owner credentials nor personal-brain are configuration requirements of
the relay.
