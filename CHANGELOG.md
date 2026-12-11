# Changelog

## v0.1.0

First stable version; runtime behavior is unchanged from the tested
v0.1.0-rc.2 build. Release candidates were not published as tags.

- Selective IPv4 SSDP and authorized Wake-on-LAN between one interface pair.
- Strict JSON configuration, bounded parsing/state/rates, pending correlation,
  notification deduplication and cancellable wake scheduling.
- Linux ARM64 daemon, static config checks and structured bounded diagnostics.
- Non-root systemd deployment, persistent external firewall guard, interface
  readiness checks, backups and explicit upgrade/rollback procedures.
- RC2 correction: three observed legacy LG SERVER declarations accepted only
  under `lg-thinq`; explicit device/selector/LOCATION policy remains required.
  Operational port additions belong in private configuration, not defaults.
- Maintainer-reported Raspberry Pi/LG ThinQ operation and resilience observations;
  see [testing](docs/testing.md#m5-owner-confirmed-raspberry-pi-validation).

IPv6, general multicast forwarding, automatic host-network repair and universal
vendor compatibility are outside this release. See [release notes](docs/releases/v0.1.0.md)
for evidence boundaries and limitations.
