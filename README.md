![cerbix-relay banner showing a selective SSDP and Wake-on-LAN relay for segmented networks](docs/assets/cerbix-relay-banner.png)

# cerbix-relay

Selective SSDP and Wake-on-LAN relay between VLANs, written in Go.

**v0.1.0** is the first stable version. Its runtime behavior is identical to
v0.1.0-rc.2, which the maintainer validated on a Raspberry Pi 4 running Debian
13.8 ARM64, including LG ThinQ discovery/control, standby wake, reboot, crash
restart and recovery after VLAN interface loss. See
[validation evidence](https://github.com/dcerbino-golib/cerbix-relay/blob/v0.1.0/docs/testing.md#m5-owner-confirmed-raspberry-pi-validation)
and the [release notes](https://github.com/dcerbino-golib/cerbix-relay/blob/v0.1.0/docs/releases/v0.1.0.md).

## What it does

- Relays authorized IPv4 SSDP searches, responses and notifications across one
  explicitly configured client/device interface pair, for multiple devices.
- Validates framing, selectors, USN relations and same-device LOCATION URLs;
  correlates responses with pending searches and deduplicates notifications.
- Accepts authorized 102-byte standard or 113-byte ThinQ Wake-on-LAN packets,
  emits standard packets, and applies bounded scheduling, cooldown and limits.
- Supports SSDP and WoL independently with explicit directions and default-deny
  JSON configuration. Queues, pending state, timers and rate budgets are bounded.
- Runs as a non-root systemd service. A separately administered persistent
  nftables guard precedes protected interface activation and relay startup.

This is an application relay for an existing routed network. It does not bridge
Ethernet, forward arbitrary multicast/IP traffic, proxy HTTP/TCP sessions, or
manage host routing, DHCP, DNS or sysctls. Existing unicast access to device URLs
remains the gateway's responsibility. The daemon never loads firewall rules.

## LG ThinQ scope and limitations

RC1 rejected observed legacy SERVER declarations and unlisted LOCATION ports.
RC2 added a finite SERVER exception only for explicitly configured `lg-thinq`
devices; the maintainer separately updated private LOCATION allowlists. The exact
three declarations are documented in [SSDP validation](docs/ssdp-validation.md).
No device, selector, port or destination is learned automatically.

The maintainer confirmed cross-VLAN discovery, control, standby power-on, power-off,
volume and pointer operation, plus direct same-VLAN operation. This does not
establish universal LG/UPnP interoperability or successful validation of every
optional vendor notification or DIAL variant. Unsupported or unauthorized
messages remain rejected. The phone application intermittently displayed an
incorrect network name or temporary offline status on the TV VLAN; the cause
was not established and operation subsequently recovered.

Other accepted limits:

- IPv4 only; one interface pair, explicit device/protocol authorization.
- Shared query socket/time-window correlation can associate responses imperfectly.
- Interface loss stops the daemon; restoring the interface/service units may
  require manual recovery. The daemon does not repair host networking.
- No continuous firewall integrity monitoring or protection from privileged
  administrators. Readiness checks and an identifying comment are not an
  integrity proof.
- Limited target observations are not load guarantees or formal security
  certification. Checksums detect corruption; release artifacts are not signed.

## Build and configuration

Module: `github.com/dcerbino-golib/cerbix-relay`. Minimum Go: **1.26.0**;
maintainer-tested compiler: **Go 1.27.4**. Runtime target: **Linux ARM64**.
Portable logic and static configuration checks also run on macOS. GVM is optional;
no external Go modules, credentials or maintainer services are required.

```sh
go build -trimpath -o cerbix-relay ./cmd/cerbix-relay
./cerbix-relay --help
./cerbix-relay --check-config --config /path/to/private-config.json
```

`--check-config` performs static validation without opening sockets; it does not
prove interface readiness, privileges or interoperability. `--config` selects
the runtime JSON file; `--print-nftables` generates guard text without loading it.
`--version` includes build/VCS information where available. Builds without a
version override identify as `dev`. Hot reload and daemonization are not provided.

Exit codes: **0** success or orderly shutdown; **1** runtime failure, including
interface topology change; **2** invalid arguments or configuration.

Use [configs/example.json](configs/example.json) only as a synthetic example;
keep real addresses, MACs, interface settings and captures outside Git. Follow
[deployment](docs/deployment.md) for private configuration, service identity,
firewall prerequisites, installation, explicit activation, upgrade and rollback.
Installing a distribution does not start it or replace private configuration.

To build the first stable distribution, use the approved clean commit; no tag
is required before building. Verify artifacts and BUILDINFO, then associate the
release tag with exactly that verified commit and publish only with explicit
maintainer approval. A published release can be reproduced from its clean tagged
checkout with the recorded toolchain. The build command is:

```sh
./deploy/build-dist.sh v0.1.0
```

This builds a static Linux ARM64 executable, BUILDINFO, SHA256SUMS, archive and
archive checksum under ignored `dist/`. It refuses a dirty tree unless explicitly
overridden for development; never use that override for a final release.
Building a distribution does not create a tag or publish a release.

## Development and verification

```sh
gofmt -l cmd internal
go vet ./...
go test ./...
go test -race ./...  # where host/toolchain support it
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /tmp/cerbix-relay-linux-arm64 ./cmd/cerbix-relay
```

Cross-compilation does not execute target tests. For offline use with an installed
toolchain, set `GOTOOLCHAIN=local`, `GOPROXY=off` and `GOSUMDB=off`.
[Testing](docs/testing.md) separates automated local checks, historical container
experiments, maintainer-reported hardware results and untested scenarios.

## Documentation and layout

- [Configuration](docs/configuration.md), [private configuration checklist](docs/private-configuration.md).
- [Deployment and recovery](docs/deployment.md), [PoC migration](docs/migration-from-poc.md).
- [Functional specification](docs/functional-spec.md), [SSDP](docs/ssdp-validation.md), [WoL](docs/wol-validation.md), [preflight](docs/preflight.md).
- [Architecture decisions](docs/adr/ADR-0002-application-relay.md), [security model](docs/adr/ADR-0006-security-firewall.md).
- [Changelog](CHANGELOG.md), [v0.1.0 release notes](https://github.com/dcerbino-golib/cerbix-relay/blob/v0.1.0/docs/releases/v0.1.0.md), [agent instructions](AGENTS.md).

`cmd/cerbix-relay` contains the CLI. `internal/` separates config, codecs,
preflight, policy, rate accounting, service state, Linux transport, runtime and
guard generation. `deploy/` contains public synthetic templates and helpers;
`testdata/` contains synthetic fixtures. Public examples are not operational
configuration. The distribution contains only a deployment-documentation subset. For links
whose targets are absent from the archive, use the
[complete v0.1.0 source documentation](https://github.com/dcerbino-golib/cerbix-relay/tree/v0.1.0),
including the changelog, validation evidence, architecture decisions and release notes.

## License

[Apache License, Version 2.0](LICENSE).
