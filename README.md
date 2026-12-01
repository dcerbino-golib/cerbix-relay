# cerbix-relay

Selective application-level SSDP and Wake-on-LAN relay between VLANs.

**Status: documentation and module bootstrap only. No relay implementation,
working command-line program, or release is available yet.** The first planned
release is v0.1.0, using Semantic Versioning.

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

These are accepted design requirements, not implemented features. See the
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

At this stage there are no Go packages to build or test. Module metadata can be
inspected with `go list -m`; no runnable relay should be inferred from it.
Future verification will include unit tests, fake clocks, fuzzing, race checks
where supported, Linux integration and isolation tests, load tests, service
regressions, remote Tailscale tests, restart/persistence tests, LG ThinQ
end-to-end tests, and Linux ARM64 cross-compilation.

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
