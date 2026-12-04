# cerbix-relay

Selective application-level SSDP and Wake-on-LAN relay between VLANs, written in Go.

**Early development: pure protocol, configuration, static policy and SSDP
correlation components are implemented through M2.2. There is no executable
relay, CLI, running service, installation
procedure or published release.** The first proposed release is v0.1.0, using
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
| `internal/wol` | Exact 102/113-byte codec, MAC validity, standard generation | Traffic authorization, cooldown, scheduling, transmission |
| `internal/config` | JSON v1 strict bounded decoding and static validation | CLI, host/interface/port readiness checks |
| `internal/ssdp` | Datagram framing, semantic validation, typed owned results, URL parsing/matching | Transport and deduplication; policy/egress and correlation are separate packages |
| `internal/preflight` | Exact limits mapping, per-capability feasibility, joint coverage, fail-closed gate | Host readiness and operational runtime prerequisites |
| `internal/policy` | Owned conjunctive policy, safe SSDP/WoL egress preparation, compact correlation provenance | Operational dispatch authorization |
| `internal/service` | Pure SSDP pending, pre-seal coalescing, Accepted-only hold/correlation, endpoint fanout, resource accounting and wake views | Deduplication, rate limiting, WoL scheduling, operational coordinator and UDP transport |

Syntax, semantics, configuration validity, static feasibility, runtime
authorization and service availability are different checks. None of the current
packages opens sockets or grants permission to forward traffic. Configuration
loading reads from a caller-owned reader; it does not inspect the host.

M2.2 is complete for the pure correlation engine. Verified maxima are P=W=1024,
D=64, J=65536, shared Q=128, H=128 and R=256, with a 32-primitive cleanup quantum.
The structural controlled resident envelope is 39,485,984 B within 45,694,976 B;
runtime scratch is bounded by 5,054,464 B within 8,388,608 B on verified ARM64
layouts. These bounds assume one owner/Plan and at most one external payload
copy plus a 48 B descriptor per shared Q credit. Capacity and current occupancy
are distinct; startup, runtime/allocator overhead and physical RSS are separate.
Fixed-Tick quiescent cleanup is bounded by 8,606,720 primitives, excluding waits
for external TX/outcome facts. No real-time latency or Raspberry Pi memory
measurement is claimed. See [service contracts](internal/service/README.md).

The future single executable will separate protocols, policy, bounded state and
Linux transport. A shared SSDP query socket and time-window correlation carry an
accepted residual risk of imperfect request/response association. The firewall
remains separately administered and must persist through relay stops/crashes.
The daemon must not change nftables, NetworkManager, DHCP, DNS, routes or sysctl.
IP selectors, UUIDs, USNs and version declarations are not authentication.

## Repository layout

```text
internal/config/       strict JSON configuration
internal/ssdp/         syntax, semantics, targets and LOCATION
internal/wol/          Wake-on-LAN payload codec
internal/preflight/    static configuration feasibility
internal/policy/       static authorization, egress and compact provenance
internal/service/      pure SSDP correlation, lifecycle and resource accounting
configs/example.json  synthetic example, not production configuration
docs/                  contracts and validation documentation
docs/adr/              accepted decisions and their evolution
```

The planned command, transport and deployment directories are
not created until needed. There are no systemd or firewall deployment templates.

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
gofmt -l internal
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

## Documentation

- [Functional specification](docs/functional-spec.md): implemented contracts versus future relay behavior.
- [JSON configuration](docs/configuration.md): every v1 field, defaults and validation.
- [SSDP validation](docs/ssdp-validation.md): syntax, semantic matrix and URL subset.
- [WoL validation](docs/wol-validation.md): payload formats and API boundaries.
- [Static preflight](docs/preflight.md): capabilities, coverage and gate.
- [Architecture decisions](docs/adr/ADR-0001-go-platforms.md), including [preflight ADR](docs/adr/ADR-0009-semantic-preflight.md).
- [Contributor and agent instructions](AGENTS.md).

## Roadmap

| Milestone | Scope | Current status |
|---|---|---|
| M0 | Bootstrap, documentation, Go module | Completed |
| M1 | JSON, WoL/SSDP codecs and validators, static preflight, quality gates | Completed; final quality gate passed |
| M2 | Correlation, conjunctive policy, rate limiting, WoL scheduler | In progress; M2.1 and M2.2 completed; next M2.3 deduplication/anti-loop |
| M3 | Linux transport and integration | Not started |
| M4 | Privileges, isolation, firewall documentation, deployment | Not started |
| M5 | Authorized Raspberry Pi/device trials and proposed v0.1.0 | Not started |

Go 1.26.0 is the verified minimum for the current pure components. M2 is not
complete: deduplication, rate limiting, WoL scheduling, operational coordination
and the overall M2 quality gate remain future work. There is no production-ready
relay; Linux ARM64 execution and hardware validation remain pending.

Do not commit operational configurations, real network/device identifiers,
credentials, captures or sensitive reports. Use synthetic fixtures; the private
Python proof of concept is not part of this repository. The intended remote
repository is https://github.com/dcerbino-golib/cerbix-relay; creation/publication
is a separate step, not assumed complete.

## License

[Apache License, Version 2.0](LICENSE).
