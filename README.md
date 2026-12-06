# cerbix-relay

Selective application-level SSDP and Wake-on-LAN relay between VLANs, written in Go.

**Early development: pure protocol, configuration, static policy and SSDP
correlation, NOTIFY deduplication, temporal accounting and a pure Wake-on-LAN
scheduler are composed by a bounded pure service coordinator; M2 is complete in
the pure model and accepted by the owner (checkpoint D). M3 is complete and accepted by
the owner: M3.1 Linux UDP datagram transport, M3.2 runtime event loop connected to
the Coordinator, M3.3 the `cerbix-relay` executable, M3.4 executable integration,
lifecycle and privilege verification in a disposable Linux namespace, and the
M3.4-F/M3.4-F2 load remediations ([ADR-0010](docs/adr/ADR-0010-cleanup-convergence-wake-isolation.md):
fixed-point cleanup, isolated Wake budget and capacity; see
[testing](docs/testing.md#executable-integration-and-load-m34)). M4 (security and
deployment) is complete and accepted by the owner: M4.1 provides a non-root service identity, a
`CAP_NET_BIND_SERVICE`-only capability model and an example systemd unit;
M4.2 adds a persistent nftables guard generated from the configuration, a
guard → interfaces → relay systemd dependency chain, runtime interface
topology checks and kernel receive-queue drop counters; M4.3 adds a reproducible
Linux ARM64 distribution build, an installation helper with separate activation,
upgrade, rollback and uninstall procedures, a private-configuration checklist and a
migration runbook ([deployment](docs/deployment.md)). M4 is verified only in
disposable Linux ARM64 containers, not on a Raspberry Pi. It is not production
ready; M5 (Raspberry Pi validation, migration, LG interoperability, regressions
and the release) is the next milestone.** The first proposed release is v0.1.0, using
Semantic Versioning.

## Purpose and boundaries

Working unicast routing does not automatically carry discovery multicast or wake
broadcasts between VLANs. The planned relay connects one explicitly configured
IPv4 client-side interface to one device-side interface. Multiple devices and
explicit flow directions are supported by the configuration model; SSDP and WoL
are independently enabled.

The planned service relays only permitted application messages. It does not
bridge Ethernet, provide generic IP forwarding, replicate arbitrary multicast,
proxy HTTP/TCP sessions or manage host networking. Ordinary unicast access to an
advertised device URL remains the existing gateway's responsibility. Restricting
application flows avoids extending an entire broadcast domain or introducing an
alternative router.

The motivating use case is LG webOS control through LG ThinQ across VLANs. The
Go code has **no verified operational LG ThinQ or DIAL interoperability**. Synthetic
concatenation fixtures do not establish equivalence to real device traffic, and
no Raspberry Pi deployment or network validation of this Go relay is claimed.

## Implemented and future components

| Component | Available now | Not implemented |
|---|---|---|
| `internal/wol` | Exact 102/113-byte codec, MAC validity, standard generation | Policy and scheduling belong to policy/service; transmission is pending |
| `internal/config` | JSON v1 strict bounded decoding and static validation | CLI, host/interface/port readiness checks |
| `internal/ssdp` | Datagram framing, semantic validation, typed owned results, URL parsing/matching | Transport and deduplication; policy/egress and correlation are separate packages |
| `internal/preflight` | Exact limits mapping, per-capability feasibility, joint coverage, fail-closed gate | Host readiness and operational runtime prerequisites |
| `internal/policy` | Owned conjunctive policy, safe SSDP/WoL egress preparation, compact correlation provenance | Operational dispatch authorization |
| `internal/service` | Pure SSDP pending, pre-seal coalescing, Accepted-only hold/correlation, endpoint fanout, NOTIFY-only deduplication, accounted rate integration, bounded WoL scheduling/cooldown, ClaimOnce coordinator and resource/wake views | Linux UDP transport |
| `internal/ratelimit` | Bounded fixed-point packet buckets, atomic escrow reservations, client pinning and settlement | Policy authority and transport attestations (ClaimOnce is in service) |
| `internal/transport` | Linux IPv4 UDP socket topology, kernel-attested ingress metadata, nonblocking Dispatch send and outcome mapping | Event loop and Coordinator facts (in `internal/relay`) |
| `internal/relay` | Single-owner runtime loop: ingress routing, ClaimOnce/Send/facts, Wake-driven timer, shutdown and fault handling | CLI, systemd, privileges, firewall (M4) |

Syntax, semantics, configuration validity, static feasibility, runtime
authorization and service availability are different checks. Only `internal/transport`
opens sockets (Linux only); no package grants permission to forward traffic. Configuration
loading reads from a caller-owned reader; it does not inspect the host.

M2.2 correlation and M2.3 NOTIFY deduplication are complete in the pure model.
M2.3 implementation commit `ea881e2be3582545ea7e6c178afbd68e63624e53` passed
independent review. NR-01's negative-path scratch premise is corrected additively;
NR-02 is the lease/wire/endpoint immutability and ClaimOnce requirement now
implemented at the M2.6 pure coordinator boundary; M3 must preserve it in transport.
The cache E is exclusively NOTIFY: no temporal cross-ingress Search/Response
suppression or general EchoTx view; M2.2 identities/lifecycle remain authoritative.
M3 (Linux transport and integration) is complete; operational anti-loop behavior
and real LG ThinQ/DIAL interoperability remain unverified until M5.

M2.4 implementation and independent review are complete at commit
`67ab6318ec47c77b8e122a94014c1333fa199bdd`. Codex implemented this milestone;
Claude independently reviewed it through R3 (zero Blocker, Major or Minor).
M24-R-01, M24-R-02 and M24-R2-01 are resolved; the rational oracle is permanent. Two observations were recorded: settlement after an incompatible first fence is
now corrected in M2.6; late-event observability after retirement remains limited. Both are detailed in the [service contract](internal/service/README.md#binding-follow-up-before-the-m26-binder).
An Offer/Grant alone is still insufficient: use the coordinator ClaimOnce boundary
and truthful future transport attestations.

M2.5 is complete in the pure model. One sequence per authorized device owns one
standard 102-byte wire; standard/ThinQ ingress uses the existing policy and codec.
Scheduling uses explicit monotone Tick, configured count (1–3) and minimum spacing,
without sockets, goroutines or autonomous timers. The immutable exclusive end is
`t0 + N*1s + (N-1)*I`; subsequent attempts are due at authenticated actual time+I,
or first definitive NotSent observation+I. There is no catch-up or automatic retry.
A published reservation consumes one slot; rate/Q/ledger denial terminates the
remaining sequence. Busy ownership and per-device cooldown survive as required.

M25C-F1 (Major) was remediated and accepted by the owner based on Codex verification.
The additional independent Claude R2 review was **waived, not passed**. The earlier
Claude review and all three historical dimensional failures are preserved: old
expectations pending352→360 and ResourceAccounting384→496 are documented separately
from passing current unit gates. This closure does not claim production readiness.

Verified maxima are P=Wphysical=1024, D=64, J=65536, shared Q=128, H=128, R=256,
E=4096 and unfinished Notify≤min(E,Q)≤128. The structural controlled resident
envelope is 40,238,760 B within 45,694,976 B; runtime scratch is 5,074,944 B within
8,388,608 B, totaling 45,313,704 B within 54,083,584 B. These assume one owner/Plan,
a bounded future registry and one external payload copy plus a 48 B descriptor per
shared Q credit (`Q*max(B,102)` external payload capacity when WoL is enabled).
The M2.5 delta allowance is 17,408 B resident and 4,096 B scratch; these are
allowances, not extra operational dispatch credits. Capacity, occupancy, backing
allocation and conditional external retention are distinct; startup, allocator/runtime overhead and RSS are separate.
The coordinator uses at most31 Engine primitives plus one bounded registry event
per K32 call. The prior17,221,761 bound applies to each Engine epoch; composed
termination and public-event costs are documented in the service contract.
Wake scans at most6,336 Engine records; external TX/outcome waits are separate. No real-time latency or Raspberry Pi memory
measurement is claimed. See [service contracts](internal/service/README.md).

The future single executable will separate protocols, policy, bounded state and
Linux transport. A shared SSDP query socket and time-window correlation carry an
accepted residual risk of imperfect request/response association. The firewall
remains separately administered and must persist through relay stops/crashes.
The daemon must not change nftables, NetworkManager, DHCP, DNS, routes or sysctl.
IP selectors, UUIDs, USNs and version declarations are not authentication.

## Repository layout

```text
cmd/cerbix-relay/      executable: CLI, configuration check, signal handling
internal/config/       strict JSON configuration
internal/ssdp/         syntax, semantics, targets and LOCATION
internal/wol/          Wake-on-LAN payload codec
internal/preflight/    static configuration feasibility
internal/policy/       static authorization, egress and compact provenance
internal/ratelimit/    pure temporal buckets, escrow and bounded ledger
internal/service/      pure correlation, NOTIFY dedup, accounting and WoL scheduler
internal/transport/    Linux UDP sockets, ingress metadata and Dispatch send
internal/relay/        runtime owner loop connecting transport and Coordinator
configs/example.json  synthetic example, not production configuration
deploy/systemd/        example units (guard, interfaces, relay) and sysusers identity
deploy/nftables/       guard ruleset generated from configs/example.json
deploy/libexec/        readiness and NetworkManager activation scripts
deploy/networkmanager/ synthetic manually activated VLAN profiles
deploy/build-dist.sh   Linux ARM64 distribution build (development machine)
deploy/cerbix-relay-deploy  installation, configuration and rollback helper (target)
internal/nftguard/     nftables guard generator (--print-nftables)
docs/                  contracts and validation documentation
docs/adr/              accepted decisions and their evolution
```

`deploy/` holds synthetic templates, not production configuration: the guard,
interface and relay units, the generated guard ruleset, the readiness and
NetworkManager scripts and example VLAN profiles, plus the distribution build and
installation helper. `deploy/build-dist.sh` writes to `dist/`, which Git ignores.
Build, installation, activation, upgrade, rollback and uninstall are in
[deployment](docs/deployment.md).

## Development and verification

The module is `github.com/dcerbino-golib/cerbix-relay` and declares **Go 1.26.0** as
its minimum. The current pure packages have been verified with Go 1.26.0 and
Go 1.27.4 on macOS ARM64; Go 1.27.4 remains the development toolchain. Future
implementations must repeat minimum-version checks. GVM is optional.
The initial production target is Linux ARM64 on Raspberry Pi. Linux ARM64 test
binaries have been cross-compiled; their execution on that platform is pending.

No dependency on personal-brain, credentials, Keychain access or maintainer
configuration is required to develop or test. There are no external Go module
dependencies. With a suitable already installed toolchain:

```sh
gofmt -l cmd internal
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go test -count=1 -coverprofile=/tmp/cerbix-relay-coverage.out ./...
go tool cover -func=/tmp/cerbix-relay-coverage.out
```

For offline checks, set `GOTOOLCHAIN=local`, `GOPROXY=off` and `GOSUMDB=off`.
Commands above are development checks, not startup or installation commands.
Tests include bounded negative inputs, ownership, cross-package consistency,
maximum configurations, fuzz targets and allocation benchmarks. Unit/race tests,
fuzz campaigns and benchmarks have run with Go 1.27.4; they do not prove all-input
correctness or real-device compatibility. See [testing](docs/testing.md) for
commands, evidence boundaries and future gates.

## Executable (M3.3)

`cerbix-relay` is a single foreground process. Active relaying requires Linux
(the initial target is Linux ARM64). On other platforms, configuration checks
work, but active execution fails explicitly without opening sockets.

```sh
go build -trimpath -o cerbix-relay ./cmd/cerbix-relay
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o cerbix-relay ./cmd/cerbix-relay
go build -ldflags "-X main.version=vX.Y.Z" ./cmd/cerbix-relay   # version injection

cerbix-relay --help
cerbix-relay --version
cerbix-relay --check-config --config /path/to/config.json
cerbix-relay --print-nftables --config /path/to/config.json   # guard ruleset
cerbix-relay --config /path/to/config.json   # runs until SIGINT/SIGTERM
```

- **Version.** Without `-X main.version`, the version is `dev`, plus the VCS
  revision recorded by the Go toolchain when available. No release has been
  published.
- **`--check-config`.** It runs the same static contracts as startup: strict
  decoding, validation, the preflight gate, policy compilation and the socket
  topology. It opens no socket and needs no privileges. It does not verify that
  interfaces exist, kernel privileges or network interoperability. A valid inert
  configuration (`{"schema_version": 1}`) is accepted.
- **`--print-nftables`.** It validates the configuration like `--check-config`
  and prints the persistent nftables guard for its topology
  ([deployment](docs/deployment.md#persistent-nftables-guard)). It changes
  nothing; an inert configuration has no guard and exits 2.
- **Diagnostics.** They show only a closed reason and a schema path, never
  configuration values or argument contents.
- **Logs.** Structured `log/slog` text goes to stderr, at the level set by
  `logging.level`.
- **Exit codes:**

  | Code | Meaning |
  |---|---|
  | 0 | Help, version, valid check or orderly shutdown |
  | 1 | Operational startup or runtime failure, including a Coordinator fault or an interface topology change |
  | 2 | Invalid arguments or configuration |

- **Not provided:** daemonization, PID file and hot reload. Restart on failure is
  left to the [example systemd unit](docs/deployment.md#systemd-unit).

`configs/example.json` is synthetic and uses documentation-range addresses. It is
not a production configuration; keep real configurations outside the repository.
Binding UDP port 9 for Wake ingress needs `CAP_NET_BIND_SERVICE` or a lowered
`net.ipv4.ip_unprivileged_port_start`. In the M3.4 disposable container (not the
target kernel), a non-root process ran SSDP-only with no capabilities, failed to
bind port 9 with exit code 1 when `ip_unprivileged_port_start=1024`, and ran fully
with only `CAP_NET_BIND_SERVICE` as an ambient capability. M4.1 adopts that model
for the [systemd unit](docs/deployment.md); target-kernel verification is part of M5.

## Documentation

- [Functional specification](docs/functional-spec.md): implemented contracts versus future relay behavior.
- [JSON configuration](docs/configuration.md): every v1 field, defaults and validation.
- [SSDP validation](docs/ssdp-validation.md): syntax, semantic matrix and URL subset.
- [WoL validation](docs/wol-validation.md): payload formats and API boundaries.
- [Static preflight](docs/preflight.md): capabilities, coverage and gate.
- [Deployment](docs/deployment.md): service identity, capabilities, systemd units, firewall guard, interface lifecycle, build, installation, upgrade, rollback and the M5 checklist (M4).
- [Private configuration](docs/private-configuration.md): checklist for the operational `config.json`.
- [Migration from a PoC deployment](docs/migration-from-poc.md): runbook with placeholders.
- [Architecture decisions](docs/adr/ADR-0001-go-platforms.md), including [preflight ADR](docs/adr/ADR-0009-semantic-preflight.md) and [cleanup convergence and Wake isolation ADR](docs/adr/ADR-0010-cleanup-convergence-wake-isolation.md).
- [Contributor and agent instructions](AGENTS.md).

## Roadmap

| Milestone | Scope | Current status |
|---|---|---|
| M0 | Bootstrap, documentation, Go module | Completed |
| M1 | JSON, WoL/SSDP codecs and validators, static preflight, quality gates | Completed; final quality gate passed |
| M2 | Correlation, conjunctive policy, rate limiting, WoL scheduler | Completed (M2.1–M2.7); accepted, checkpoint D applied |
| M3 | Linux transport and integration | Completed (M3.1–M3.4, M3.4-F, M3.4-F2); accepted by the owner. Verified in Linux ARM64 containers, not on Raspberry Pi |
| M4 | Security and deployment: non-root identity, capabilities, systemd, fail-closed firewall, interface lifecycle | Completed (M4.1–M4.3); accepted by the owner. Verified in Linux ARM64 containers, including a simulated PoC migration; not on Raspberry Pi |
| M5 | Raspberry Pi validation and release: target inventory and private configuration (M5.1), migration and LG interoperability (M5.2), reliability and regressions (M5.3), proposed v0.1.0 (M5.4) | Next milestone; not started |

Go 1.26.0 is the verified minimum for the current pure components. The M2.7
overall gate remediated M27-F1 and M27-F3; M3 transport obligations T1–T9 are in
the [functional specification](docs/functional-spec.md#m27-final-m2-gate-and-m3-transport-obligations). There is no production-ready relay; Linux ARM64 execution is verified only in disposable containers, and hardware validation remains pending (M5).
M2.6 implements single-owner service composition with a Q-bounded registry and
ClaimOnce. The coordinator privately authenticates native work, ledger, exact
wire and endpoint; mutable Offer backing is not exposed. Started/outcome/return/
closure remain distinct, and Shutdown preserves borrowed ownership. SSDP O-R3-1
is resolved without changing Wake W7-R. Stale-after-retirement observations remain
limited without tombstones. Checkpoint D records the M2 closure.
Target privileges, firewall and boot behavior, hardware calibration and device
interoperability remain M5 gates; no production readiness is claimed.

Do not commit operational configurations, real network/device identifiers,
credentials, captures or sensitive reports. Use synthetic fixtures; the private
Python proof of concept is not part of this repository. The public
repository is https://github.com/dcerbino-golib/cerbix-relay. No release or tag
has been published; v0.1.0 is proposed only after the M5 gates.

## License

[Apache License, Version 2.0](LICENSE).
