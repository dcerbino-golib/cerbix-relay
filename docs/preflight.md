# Static semantic configuration preflight

`internal/preflight` is a pure composition package between formal configuration
validation and future runtime setup. It implements the accepted feasibility
contract; it is not authorization, host readiness, message delivery or device
interoperability. No CLI/application caller exists yet. See
[configuration](configuration.md), [SSDP validation](ssdp-validation.md) and
[ADR-0009](adr/ADR-0009-semantic-preflight.md).

## Separation and API

Dependencies are preflight→config/ssdp/wol, with no inverse dependency. Analyze
calls config.Validate for typed configurations as well as decoded ones. No API,
JSON field, default, protocol ceiling or profile in existing packages is changed.

```go
func MapSSDPLimits(l config.Limits) (ssdp.Limits, error)
func Analyze(c config.Config) (Assessment, error)
func (a Assessment) State() State
func (a Assessment) PassesGate() bool
func (a Assessment) ProtocolState(p Protocol) State
func (a Assessment) DeviceState(device int) State
func (a Assessment) DeviceProtocolState(device int, p Protocol) State
func (a Assessment) Issues() []Issue
func (a Assessment) Capabilities() []Capability
func (a Assessment) Endpoints(device int) []EndpointDescriptor
func (a Assessment) CoverageAt(capability int, revisionCase RevisionCase, endpoint EndpointRef) (Coverage, bool)
```

MapSSDPLimits assigns SSDPDatagramBytes→DatagramBytes, SSDPMessages→Messages,
SSDPHeaders→Headers and SSDPLineBytes→LineBytes, all int→int by name, then validates
the result. No default, clamp, lossy conversion or fallback. Profiles Strict and
LGThinQ are mapped explicitly; neither creates target aliases or revision claims.
Zero limits are errors, even for an otherwise inoperative protocol.

## Inventory and dependencies

A capability is a static proof obligation, not a packet or scheduled send.
Activation requires the global protocol, relevant device configuration and
selectors; missing required directions are formal errors, not silent deactivation.

| Kind | Inventory for each device |
|---|---|
| Q / Search | One for each active ST, including ssdp:all |
| R / Response | One for each active concrete ST; never R(all) |
| N / Notify | One for every active NT×NTS combination |
| W / Wake | One when WoL is enabled and device.wol is present |

Invalid active targets remain in the inventory with negative results. ST/NT/NTS
are independent exact lists. Empty selectors are intentionally default-deny;
semantic issues in dormant targets produce warnings rather than active failures.
Formal validation still applies to every present block, including disabled ones.

WireFeasible means that at least one local witness fits all relevant budgets.
Feasible additionally includes the approved path dependency. For concrete ST,
Q and R require both wireQ and wireR of the same device/target. A wire R with no
possible minimal Q is an unexpected internal contradiction in the current subset.
For ssdp:all, Q must fit locally **and** at least one concrete R on the same device
must fit. No concrete entries yields OrphanSearch; entries with no feasible R
yield NoConcreteResponse. A locally valid Q whose concrete response cannot fit
has DependentResponse. No other device repairs that dependency.

For A={all,a}, B={all,b}, there are six obligations, not six prescribed multicast
transmissions. A={all}, B={b} leaves A impossible and the overall result Partial.
One feasible concrete entry never hides another impossible entry on that device.
M2 alone will decide fanout/coalescing/pending/dedup and packet accounting.

Inventory order is device order; each ST Q then concrete R; NT order and fixed
alive/byebye/update subtype order; then W. Indices refer to original configuration
lists, not sorted lists. They must not be reused against a subsequently changed
configuration without analysis of that configuration.

## Witness semantics and revisions

Private bounded witnesses use the exact configured target, structurally coherent
UUID/USN, minimal required headers, max-age=0 and the shortest authorized LOCATION
endpoint where needed. Zero max-age is structurally valid but not useful lifetime;
max-age=1 has equal length. Actual paths, queries, metadata and larger numbers can
require larger budgets than a minimum witness.

Target syntax is checked at reference ceilings using ParseDatagram and
ValidateMessage to distinguish invalid target from insufficient configured
budgets. Endpoint combinations are checked with ParseLocation/MatchLocation;
WoL validity uses BuildStandard. There is no parallel protocol grammar, exposed
wire witness or egress serializer. Unexpected construction/validation drift is
Internal, not a normal device incompatibility.

| Capability | Pertinent RevisionCase values |
|---|---|
| Search | Unspecified, UPnP10, UPnP11, UPnP20 |
| Response / alive | UPnP10, UPnP11, UPnP20 |
| byebye | LegacyUnspecified, ModernUnspecified, UPnP10, UPnP11, UPnP20 |
| update | ModernUnspecified, UPnP11, UPnP20 |
| Wake | No SSDP revision or LOCATION cell |

These are observable declaration/evidence cases, not guaranteed device versions.
LGThinQ and Strict use the same cases. A capability requires at least one
**joint** revision/endpoint witness, not every revision; Search and Response
revisions need not match. This does not negotiate/downgrade received messages.

## Exact factorized coverage

EndpointRef contains Present, SchemeIndex and PortIndex, preserving the original
scheme/port cross-product order for the configured device. EndpointDescriptor
contains Ref and LengthDelta only: no IP, URL, scheme text or port is retained.
U0 is the length of the shortest authorized URL scheme://literal-IPv4[:port],
without path/query. Only default 80 HTTP/default 443 HTTPS omit the port; ties use
the first configured endpoint. This constructs a proof, never rewrites an input URL.

For each revision r, store Br (total bytes for the base witness), Hr (header count)
and Or (longest line excluding LOCATION). For endpoint e, delta(e)=URLlength(e)-U0:

```text
B(r,e) = Br + delta(e)
H(r,e) = Hr
L(r,e) = max(Or, 11 + U0 + delta(e))
```

B includes all CRLF and delimiters; H counts headers; L includes CRLF and the
start-line. The constant 11 is LOCATION name+colon+CRLF. Non-LOCATION capabilities
use their complete base sizes and Or. U0 is 14..29, delta 0..7 for the current subset.

CoverageAt returns a numeric Need{B,H,L} and Fits. Its second bool means recognized
and applicable, **not allowed to transmit**. A recognized cell can be Fits=false.
Response/alive/update require a present endpoint reference configured for that
device. Search/byebye require canonical None=EndpointRef{}; Present=false with
nonzero indices is invalid. Wrong index/revision/ref, Wake or a target lacking
valid rows returns zero/false. Unknown device scope queries return Invalid and
out-of-range Endpoints returns nil; negative/large indices do not fall back.

The full Cartesian matrix is not stored. Rows and endpoint deltas compute one
joint cell on demand. A minimum for B and an unrelated minimum for L cannot be
combined as if they were one witness. Coverage is summarized by visiting bounded
numeric cells, not by accepting marginal coverage of each axis independently.
For example, Response root at documented host 192.0.2.1 needs 186/6/64 for 1.0 at
HTTP 80 and 205/7/64 for 1.1 at HTTP 80. HTTPS 65535 adds 7 bytes: 1.0 can fit 193 bytes
while 1.1 needs 212. With 205/7/64, both axes have some coverage but the last cell fails.

At least one passing joint cell is enough per active capability. If the capability
remains final-feasible, one CoverageLimited warning reports missing-cell count
and totally uncovered-endpoint count separately. Missing coverage of only some
revisions is not a new prohibition. No warning per cell and no raw endpoint list.

## States, scopes, diagnostics and gate

Assessment has private owned numeric records. Capabilities and Cases, Issues and
Endpoints are independent copies. No raw target, IP, MAC, URL, ID, Config reference
or source string is retained. The caller must not mutate Config during Analyze;
mutation afterward cannot change the result, but invalidates its applicability
to the new configuration. Concurrent reads of an unchanged result are safe.

| State | Meaning | PassesGate |
|---|---|---|
| Invalid / zero / unknown | Incomplete or invalid assessment | false |
| Inert | No active capabilities, no blocking issue | true |
| Feasible | Every active capability is final-feasible | true |
| Partial | Some capabilities fail | false |
| Impossible | Active capabilities, all fail | false |

States are available globally, per protocol SSDP/WoL, per device and per
device×protocol. Aggregation uses disjoint leaves; WoL success cannot mask SSDP
failure. The gate checks completion, recognized enums/severities, counters,
inventory/rows/refs/dependencies, hierarchy and issue consistency, not just state.
It is bounded but not O(1). Every final-failed capability has exactly one Failure
issue (the contract's Error severity); no Failure can pass the gate. Warning/Info
never repair a failure. Zero value fails closed.

Analyze returns zero Assessment plus typed Error for Formal, Mapping or Internal
errors. Expected semantic impossibility returns a complete Assessment, nil error
and negative gate. Unexpected witness errors return Internal and zero, never a
partially successful result. MapSSDPLimits is independently callable and reports
Mapping errors; formal Config validation precedes it in Analyze.
Issue severities are Info, Warning and Failure. Codes are Formal, Mapping,
Internal, Target, Endpoint, DatagramBudget, HeaderBudget, LineBudget, OrphanSearch,
NoConcreteResponse, DependentResponse, CoverageLimited, Dormant and NoCapabilities.
Formal/Mapping/Internal are API error categories; the other codes describe
assessment diagnostics as appropriate. Paths use schema and bounded indices,
not caller IDs/strings. Primary order is target→endpoint→datagram→headers→line→dependency;
dormant warnings follow active diagnostics of that device, with inert protocol
summaries afterward. A failing capability is not dropped to reduce diagnostics.

Future application pattern (not an implemented command): call Analyze, return
on error, reject if !assessment.PassesGate(), then perform the separately required
runtime/host checks before any network effect. Never treat nil error alone as a
positive verdict. Passing this gate is neither authorization nor readiness.

## Verified structural bounds

| Quantity | Bound |
|---|---:|
| Static Q/R/N/W capabilities | 5184 |
| SSDP revision rows | 18432 |
| Endpoint descriptors | 2048 |
| Global/protocol/device scopes | 195 |
| Theoretical expanded outcomes, including WoL | 304192 |
| Diagnostics, conservative upper bound | 7360 |

A valid synthetic JSON under 65536 bytes reaches 64 devices with 16 ST, 16 NT, 3 NTS,
WoL and 32 endpoints/device. Rows dependent on LOCATION=9216; other SSDP rows=9216;
expanded outcomes=9216*32+9216+64. WoL has no SSDP revision rows. Diagnostic bound
is 5184+2048+128 and is conservative, not a simultaneously reachable maximum.
These are storage/work obligations, never counts of runtime packets, clients,
transmissions or guarantees of throughput. Record payload and backing capacity
exclude temporary witnesses, allocator/GC overhead and copies retained by callers.
Local allocation benchmarks do not predict or guarantee Raspberry Pi performance.
