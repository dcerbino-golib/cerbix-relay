# cerbix-relay

Selective application-level SSDP and Wake-on-LAN relay between VLANs.

**Status: early development. The internal Wake-on-LAN payload codec, JSON
configuration package, SSDP datagram parser, and SSDP semantic validator are
implemented and tested; no runnable relay, service command, or release is
available yet.**
The first planned release is v0.1.0, using Semantic Versioning.

## Why this project exists

IP unicast connectivity between a controller and a device does not automatically
carry discovery multicast or wake-up broadcasts across VLAN boundaries.
cerbix-relay is intended to relay explicitly permitted discovery and wake-up
messages while leaving ordinary routing to the existing network gateway.

The initial use case is LG webOS control through LG ThinQ from another VLAN.
A private Python proof of concept reportedly demonstrated discovery, control,
power-off, and wake-up in one installation. This is experimental evidence from
that installation, not validation of the future Go implementation or a guarantee
for every TV, application version, or network.

## Planned behavior

- IPv4 and one explicitly configured pair of interfaces, with multiple allowed
  devices and explicit flow directions.
- Independently enabled SSDP and Wake-on-LAN components.
- Strict SSDP validation, ST/NT/NTS allowlists, LOCATION checks, bounded pending
  requests, deduplication, rate limiting, and loop prevention.
- A shared SSDP query socket, with time-window correlation and a documented
  residual risk of imperfect request/response association.
- Concatenated SSDP responses, subject to representative framing fixtures and
  compatibility tests that are still outstanding.
- Exact standard 102-byte and LG ThinQ 113-byte wake packets, MAC allowlists,
  standard-packet regeneration, and a bounded nonblocking per-device scheduler.
- Versioned JSON configuration, strict validation, default-deny policies,
  planned `--config` and `--check-config` flags, and no hot reload in v0.1.

This list describes the planned relay, not a feature-complete implementation.
The internal WoL payload codec, static configuration validation, SSDP parser, and
semantic validator are implemented. Correlation, traffic authorization policy,
transport, forwarding, and the scheduler are not implemented. See the
[functional specification](docs/functional-spec.md) for acceptance criteria,
provisional parameters, and unresolved compatibility evidence.

## Architecture and security boundaries

The planned service is one modular Go executable, separating protocols, policy,
state, and Linux transport. Platform-specific transport will use build
constraints; protocol logic should remain testable on macOS. Logging will use
`log/slog`, with bounded resources and orderly cancellation and shutdown.

The relay will not create an Ethernet bridge, provide generic IP forwarding,
proxy HTTP/TCP control sessions, or manage the host network. Existing unicast
connectivity to advertised device URLs remains a prerequisite.

Firewall and interface setup are separate administrative responsibilities.
The planned systemd deployment uses a dedicated non-root account and privileges
verified on the target kernel. Isolation must survive relay stops and crashes
and be coordinated with interface activation. The daemon must not change
nftables, NetworkManager, DHCP, DNS, routes, or sysctl settings. No host-network
changes or deployment templates are provided by this bootstrap.

IP and subnet filtering are not strong authentication. Resource limits reduce
exposure but do not by themselves eliminate spoofing or amplification risks.
Compatibility with existing host services, including Docker and Tailscale, must
be tested before production use.

## Platforms and development

- Initial production target: Linux ARM64 on Raspberry Pi.
- Current maintainer development environment: macOS ARM64, Go 1.27.4.
- Declared initial module minimum: Go 1.26.0. Use a maintained patch release.
  Compatibility testing with that minimum is not yet complete.

Go 1.27.4 is the toolchain currently used, not a requirement to use GVM.
GVM, personal-brain, macOS Keychain access, and maintainer credentials are not
required to develop, build, or test the project. The maintainer uses personal-brain
for persistent knowledge; external contributors may work without it. It is not
a runtime or build dependency.

The `internal/wol` package parses standard and ThinQ payloads and regenerates
standard magic packets. It has been tested with Go 1.27.4 on macOS ARM64 using
unit tests, the race detector, coverage, fuzzing, and allocation benchmarks.
Successful parsing identifies a destination; it does not authorize or send a
packet. Authorization policy and the scheduler are not implemented.

The `internal/config` package implements JSON schema v1 with bounded reading,
strict decoding, static validation, and default-deny configuration semantics.
It rejects unknown or duplicate keys, alternate key casing, null values, invalid
Unicode, incompatible types, invalid limits, and trailing documents. Network
addresses, devices, flow directions, and allowlists must be explicit; configuration
validity does not authorize traffic at runtime.

The [synthetic example](configs/example.json) is validated automatically by the
tests. It is not an operational configuration. Config validation does not inspect
host interfaces, resolve DNS, check whether ports are available, or open sockets.
There is no CLI or runnable `--check-config` command yet.

Config has been tested with Go 1.27.4 on macOS ARM64 using unit tests, the race
detector, coverage, separate decoder/validator fuzz targets, and allocation
benchmarks. The measured statement coverage is 97.6% for config and 100% for wol;
these figures are not proof of correctness for all inputs.

The `internal/ssdp` package implements bounded, header-only syntactic parsing of
M-SEARCH, NOTIFY, and HTTP/1.1 200 responses. It requires strict CRLF framing,
rejects critical-header duplicates and Transfer-Encoding, and accepts only zero
Content-Length when present. Header values retain their original bytes, including
OWS and opaque obs-text. Unknown repeated headers remain ordered and are not
silently merged.
Only complete HTTP 200 responses may be concatenated, with atomic rejection of
invalid datagrams. Concatenation fixtures are synthetic; their equivalence to
real LG traffic has not been verified. This parser does not validate field
semantics, authorize traffic, correlate requests, or perform network operations.

`ValidateMessage` separately validates message-kind and subtype requirements,
supported UPnP declarations, target/USN relationships, numeric fields, and
recognized LOCATION URLs. It also checks directly constructed messages against
the syntax and resource limits. The explicit `strict` and `lg-thinq` profiles
currently enforce the same contract, with no undocumented LG exceptions.
`ParseLocation` checks URL structure; `MatchLocation` separately checks an explicit
IPv4 endpoint rule. Neither operation performs DNS resolution or HTTP requests.

The semantic result owns an immutable snapshot, with typed accessors for consumed
fields and independent copies of collections. Informational fields such as DATE
and CPUUID, and unknown extensions, remain explicitly opaque. Their preservation
does not authorize forwarding or raw logging. Future egress policy must decide
how to handle extensions, including alternative URLs. A consumer must use the
representation that was validated rather than forward a subsequently modified
input. Semantic validity and endpoint matching do not authorize relay traffic.

SSDP has been tested with Go 1.27.4 on macOS ARM64 using unit tests, the race
detector, coverage, fuzzing, and allocation benchmarks. Measured SSDP statement
coverage is 98.7%; coverage and synthetic cases do not establish interoperability
with LG ThinQ or DIAL. Correlation, transport, and egress remain unimplemented.

Linux ARM64 verification is limited to cross-compiling all three packages' tests;
those tests have not been executed on Linux ARM64. Go 1.26 remains unverified.
No new network or hardware tests have been performed.

With the verified development toolchain, run `go test ./...` to test the internal
packages. There is still no executable relay. Future verification includes
fake clocks for stateful components, Linux integration and isolation tests,
load tests, service regressions, remote Tailscale tests, restart/persistence
tests, LG ThinQ end-to-end tests, and execution on the production target.

## Documentation and contribution boundaries

- [Architecture decisions](docs/adr/ADR-0001-go-platforms.md), starting with ADR-0001.
- [Functional specification](docs/functional-spec.md).
- [Agent and contributor instructions](AGENTS.md).

Do not commit operational configurations, real network addresses, device MACs,
private captures, credentials, or local reports. Examples and fixtures must use
synthetic data. The private Python proof of concept is not included.

Module identity: `github.com/dcerbino-golib/cerbix-relay`.
The intended repository is https://github.com/dcerbino-golib/cerbix-relay;
its creation and publication are separate steps and have not been verified here.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
