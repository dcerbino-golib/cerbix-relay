# JSON configuration v1

This is the implemented schema for `internal/config`, not a runnable daemon's
installation guide. All paths below are relative to the root object. Values and
spelling are exact and case-sensitive unless explicitly stated. No credentials
or host setup belong in this schema. See the [synthetic example](../configs/example.json).

## Three separate checks

- `config.Decode(io.Reader) (Config, error)` bounded-reads one document, checks
  JSON/schema/Unicode, applies only the documented defaults and calls Validate.
  It returns zero Config on error. It does not close the reader or provide IO
  deadlines; the caller owns those responsibilities.
- `config.Validate(Config) error` validates normalized typed values, including
  programmatically built objects. It neither supplies defaults nor mutates input.
  Addresses/prefixes use net/netip, ports uint16, durations time.Duration, MACs
  wol.MAC. Direct durations must be exact integer milliseconds.
- `preflight.Analyze(Config)` separately checks [semantic feasibility](preflight.md).
  Decode/Validate success does not imply useful SSDP limits or valid target
  grammar. Feasibility does not authorize runtime traffic or verify host readiness.

There is no CLI or `--check-config` implementation. No DNS resolution, host
interface lookup, socket binding or network configuration is performed.

## Strict JSON envelope

The root must be one object. Empty input, null at any depth, unknown fields,
alternate decoded key casing, duplicate decoded keys (including escape-equivalent
keys), incompatible types and trailing documents/non-whitespace are rejected.
JSON whitespace after the document is allowed. Valid JSON escapes in keys are
allowed when the decoded spelling matches the schema; they do not evade duplicate
checks. Numbers for integer fields must be JSON integer tokens within signed
64-bit parsing range and the field's own range: no fractions, exponent notation,
leading plus or JSON-invalid leading zeros. `-0` is numeric zero and succeeds only
where zero is permitted; it is not a request for a default.

Raw UTF-8 must be valid; unpaired/malformed Unicode surrogate escapes are rejected,
not replaced. JSON strings are not generally ASCII-only, but each field below
has its own narrower grammar. There is no general Unicode normalization, trim,
CIDR masking, case folding, alias expansion or repair of invalid values.

Hard decoder ceilings, not JSON settings: **65536 bytes** per document (reads at
most 65537 to detect oversize), **12 container levels** (root at level 1), decoded
keys 64 bytes, decoded strings 1024 bytes and each array 64 items before its tighter
field limit. Schema shape may make some generic ceilings unreachable. Size is
checked before parsing; unknown keys such as config_bytes/json_depth are errors.
Reader errors and validation errors expose fixed codes/schema paths, never the
input document, unknown key text or raw IO error. First error ordering is bounded
and deterministic; no partial Config is exposed.

## Presence and defaults

Only schema_version is universally required. Other requirements are conditional
below. Optional arrays omitted or empty mean no entries, not wildcard access.
Optional objects omitted mean absent, except protocol/settings blocks whose
scalar defaults are listed below. Explicit false is allowed; explicit zero or
empty text is not omission and must pass validation. Objects present while a
protocol is disabled are still fully validated, including device profiles,
LOCATION rules, MACs, limits and timing relations.

An object `{}` for interfaces still requires both complete children. A device
SSDP object requires profile even if its lists are empty. No missing value means
unlimited capacity or implicit authorization.

## Root and network fields

| JSON path | Type | Required / omitted behavior | Accepted values and dependencies |
|---|---|---|---|
| `schema_version` | integer | Always; no default | Exactly 1 |
| `interfaces` | object | Required if either protocol enabled, devices nonempty or client_sources nonempty; otherwise absent allowed | Exactly client/device objects when present |
| `interfaces.client` | object | Required with interfaces | Complete client-side interface |
| `interfaces.device` | object | Required with interfaces | Complete device-side interface |
| `interfaces.client.name`, `interfaces.device.name` | string | Required in each interface | 1..15 ASCII letters/digits/underscore/hyphen/dot; neither . nor ..; names distinct |
| `interfaces.client.address`, `interfaces.device.address` | IPv4 string | Required | Usable local host in its prefix, not network/broadcast |
| `interfaces.client.prefix`, `interfaces.device.prefix` | CIDR string | Required | Canonical masked IPv4 /1../30; two prefixes nonoverlapping |
| `interfaces.client.broadcast`, `interfaces.device.broadcast` | IPv4 string | Required | Exactly prefix's directed broadcast; not 255.255.255.255 |
| `client_sources` | array of CIDR strings | Empty by default; nonempty if either protocol enabled | ≤64 canonical IPv4 /1../32, wholly within client prefix, mutually nonoverlapping |
| `directions` | object | Empty/no flows by default | Individual optional fields below |
| `directions.search` | string | Required for active nonempty ST | Only client-to-device |
| `directions.response` | string | Required for active nonempty ST | Only device-to-client |
| `directions.notify` | string | Required for active nonempty NT×NTS | Only device-to-client |
| `directions.wake` | string | Required when WoL enabled and a device has wol | Only client-to-device |
| `ssdp` | object | Optional; defaults below | Does not enable WoL |
| `wol` | object | Optional; defaults below | Does not enable SSDP |
| `devices` | array of objects | Empty by default; nonempty if either protocol enabled | ≤limits.max_devices, absolute ceiling 64 |
| `logging` | object | Optional | Does not instantiate a runtime logger |
| `logging.level` | string | Default info | debug, info, warn, error |
| `limits` | object | Optional | Finite defaults below |

Usable local/device IPv4 excludes IPv6 and mapped IPv6, unspecified, loopback,
link-local, multicast, limited broadcast, 0/8 and 240/4. It must not be the configured
prefix's network or broadcast. Addresses need not be RFC 1918: documentary ranges
are valid test inputs. Text is parsed by netip; no host is contacted.
Client source prefixes are ranges, validated for masking/containment/nonoverlap;
the validator does not test actual clients. Directions absent are represented as
empty typed enum values; an explicitly empty JSON direction string is invalid.
Declared directions without selectors do not create traffic capabilities.

## Protocol settings

All quantities in this table are integers except enabled. An omitted disabled
port becomes a typed zero sentinel; **explicit JSON 0 is invalid even disabled**.
Ports must be explicit when their global protocol is enabled.

| JSON path | Type/unit | Default on omission | Range / dependency |
|---|---|---:|---|
| `ssdp.enabled` | boolean | false | true independently enables only the configured SSDP model |
| `ssdp.query_port` | UDP port integer | Absent/typed 0 while disabled | 1024..65535, excluding 1900 and conflicts with enabled WoL port |
| `ssdp.multicast_ttl` | hops integer | 2 | 1..2 |
| `ssdp.mx_max_seconds` | seconds integer | 5 | 1..5 |
| `ssdp.pending_ttl_ms` | milliseconds integer | 10000 | (mx_max_seconds*1000+1000)..10000 |
| `ssdp.dedup_window_ms` | milliseconds integer | 1000 | 1..1000 |
| `wol.enabled` | boolean | false | No MAC or device is added implicitly |
| `wol.port` | UDP port integer | Absent/typed 0 while disabled | Exactly 9 |
| `wol.send_count` | packets integer | 3 | 1..3 |
| `wol.send_interval_ms` | milliseconds integer | 200 | 1..1000 even when send_count=1 |
| `wol.cooldown_ms` | milliseconds integer | 2000 | 2000..60000; planned cooldown from last actual send |
| `wol.retry_count` | integer | 0 | Exactly 0; no extra automatic sequence |

The 1000 ms pending margin and all numeric defaults are approved initial values to
be tested, not late-response correlation or production guarantees. The timing,
queue and rate fields are validated data enforced at runtime by the M2 scheduler
and rate accounting and the M3 executable; initial values still require target
measurement (M5). Maximum send span is (3-1)*1000=2000 ms; conversions are bounded.
MX validity of a message remains separate from the configured runtime maximum.

## Devices and explicit selectors

| JSON path | Type | Required / default | Range / dependency |
|---|---|---|---|
| `devices[].id` | string | Required | 1..64 ASCII letters/digits/_/-; unique, case-sensitive |
| `devices[].address` | IPv4 string | Required | Unique usable host in device prefix, different from relay's device-side address |
| `devices[].ssdp` | object | Absent means no SSDP policy for device | If present, validate every field even globally disabled |
| `devices[].ssdp.profile` | string | Required with ssdp | Exactly strict or lg-thinq; no custom profiles or inference |
| `devices[].ssdp.st` | string array | Empty | ≤16 distinct exact strings, each 1..256 bytes ASCII 0x21..0x7e |
| `devices[].ssdp.nt` | string array | Empty | Same cardinality/grammar as st; independent list |
| `devices[].ssdp.nts` | string array | Empty | ≤3 distinct values: ssdp:alive, ssdp:byebye, ssdp:update |
| `devices[].ssdp.location` | object | Required if ST nonempty or NT×NTS includes alive/update, even disabled | Optional for byebye-only or empty selectors |
| `devices[].ssdp.location.hosts` | IPv4 string array | Required when location present | Exactly one value, equal to device.address |
| `devices[].ssdp.location.schemes` | string array | Required when location present | 1..2 distinct entries from http/https, exact lowercase |
| `devices[].ssdp.location.ports` | integer array | Required when location present | 1..16 distinct integer ports 1..65535 |
| `devices[].wol` | object | Absent means no WoL policy for device | Does not follow from SSDP |
| `devices[].wol.mac` | string | Required with wol | Exactly six two-digit hexadecimal octets separated by colons, either hex case; unique binary MAC across devices |

MACs must be nonzero unicast, verified through wol.BuildStandard, not a second
validity implementation. For example 02:00:00:00:00:10 is synthetic and locally
administered. Multicast/broadcast/zero are rejected, but parsing does not prove
that the device owns the MAC or permits traffic.

LOCATION ports remain an explicit per-device allowlist, including for `lg-thinq`.
A TV may advertise different ports after a restart; an owner must review new
ports, update the private configuration and restart through the deployment
runbook. No learned ports, wildcard ports, DNS destinations or unrestricted
URL destinations are enabled. See the [LG SERVER exceptions](ssdp-validation.md).

LOCATION schemes and ports form a cross-product for that single host. The schema
cannot express paired scheme/port tuples or per-path policy. It has no USN pin,
custom UUID mapping or learned device. Config accepts lexical ST/NT strings;
[preflight](preflight.md) additionally checks [SSDP grammar](ssdp-validation.md).
Target aliases, case equivalence and wildcard expansion are never implicit.

NT or NTS empty means no announcement product. A device with no effective protocol
selectors is allowed and contributes no capability. A globally enabled protocol
with empty selectors can be intentionally default-deny, with valid network
settings still required. A profile alone does not populate allowlists.

## Limits and rates

All scalar limits below are optional positive integers with **minimum 1** and
**maximum equal to the listed default**. Lower positive values are allowed only
when all cross-field relations hold. Units are counts unless specified.

| JSON path | Default = maximum | Unit / relation |
|---|---:|---|
| `limits.max_devices` | 64 | devices; ≥len(devices) |
| `limits.ssdp_datagram_bytes` | 8192 | bytes; ≥ssdp_line_bytes |
| `limits.ssdp_messages` | 8 | messages/datagram, not an obligation to fill it |
| `limits.ssdp_headers` | 64 | headers/message |
| `limits.ssdp_line_bytes` | 1024 | bytes including CRLF; ≤datagram |
| `limits.pending_total` | 1024 | pending subscribers |
| `limits.pending_per_client` | 16 | subscribers/client; ≤pending_total |
| `limits.response_packets_per_request` | 64 | packets/request |
| `limits.response_bytes_per_request` | 65536 | bytes/request; ≥ssdp_datagram_bytes |
| `limits.dedup_entries` | 4096 | entries |
| `limits.ssdp_queue` | 128 | queued work items; >min(wol_queue, len(devices)) when SSDP and WoL are both enabled |
| `limits.wol_queue` | 64 | queued work items |
| `limits.search_per_client.per_second` | 5 | events/second; ≤search_global.per_second |
| `limits.search_per_client.burst` | 10 | events; ≤search_global.burst |
| `limits.search_global.per_second` | 50 | events/second |
| `limits.search_global.burst` | 100 | events |
| `limits.responses_per_device.per_second` | 50 | events/second; ≤responses_global.per_second |
| `limits.responses_per_device.burst` | 100 | events; ≤responses_global.burst |
| `limits.responses_global.per_second` | 100 | events/second |
| `limits.responses_global.burst` | 200 | events |

`limits.search_per_client`, `limits.search_global`, `limits.responses_per_device`
and `limits.responses_global` are optional objects. Missing members receive their
individual defaults, then cross-field checks apply; reducing only a global value
may therefore require explicitly reducing its per-client/device counterpart.
There is no burst≥per_second relation because their units differ. No new fields
for WoL/NOTIFY/egress budgets exist: they are derived from the fields above
(Wake: see below).
No shutdown timeout field is defined yet.

**Wake isolation (M3.4-F2, accepted [ADR-0010](adr/ADR-0010-cleanup-convergence-wake-isolation.md)).**
`limits.ssdp_queue` is shared by SSDP and Wake work, registry records and rate
leases. With WoL enabled, `min(wol_queue, len(devices), ssdp_queue−1)` slots are
reserved for Wake; SSDP can use the rest and live SSDP work is never evicted.
With SSDP and WoL both enabled, `ssdp_queue ≤ min(wol_queue, len(devices))` is
rejected with `relation $.limits.ssdp_queue`; no protocol is silently disabled.
This is an accepted compatibility change: such small mixed-protocol queues were
accepted before M3.4-F2. Defaults (128, 64, ≤64 devices) remain valid.
Wake frames never consume `responses_global`. Their budget is derived, with no
new JSON field: per device `ceil(send_count·1000/cooldown_ms)` frames/s (at least
1) with burst `send_count`; aggregate = per device × `min(wol_queue, len(devices))`
(at most 2/s and burst 3 per device, 128/s and burst 192 overall). Process egress
is therefore bounded by `responses_global` plus that Wake aggregate. These limits are enforced by the
running relay; none of them changes host networking. Small SSDP limits can be formally valid but infeasible.

## Examples and failure boundaries

The complete minimal inert configuration passes Decode and Analyze with state
Inert and PassesGate=true; it is not a command to start a service:

```json
{"schema_version":1}
```

The unchanged [example.json](../configs/example.json) is a synthetic configuration
of both protocols and explicit selectors. It passes Decode and static preflight
with state Feasible. It makes no claim that any address is assigned or device is
reachable, and it must not be used as an operational configuration unchanged.

On invalid input, Decode returns zero Config plus a sanitized *config.Error.
Validate returns a fixed code/path on the first failure without changes. Analyze
can return nil error but Partial/Impossible: callers must check its gate.
None of these checks installs firewall rules or authorizes forwarding.
