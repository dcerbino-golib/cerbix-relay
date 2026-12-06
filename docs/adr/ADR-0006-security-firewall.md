# ADR-0006: Security, privileges, and firewall ownership

Status: Accepted design. M4.1 adds the service identity, capability model and an
example systemd unit (container-verified); firewall and interface readiness (M4.2)
are not implemented.
Date: 2026-12-01; M4.1 update 2026-12-06

## Context

The host can run other services whose routing and firewall behavior must remain
available. Relay process health alone cannot guarantee host-network isolation.

## Decision

Plan a systemd service with a dedicated non-root user and privileges verified
on the target kernel. Administer firewall protection separately from the daemon.
Protection must survive relay stops/crashes and be coordinated with interface
activation for fail-closed deployment.

The daemon must not change nftables, NetworkManager, DHCP, DNS, routes, or sysctl.
Never flush the ruleset or indiscriminately rewrite Docker/Tailscale rules.

### M4.1 service identity and privileges

- Static system user and group `cerbix-relay` (systemd-sysusers); the service
  owns no file. Executable `root:root 0755`, configuration directory
  `root:cerbix-relay 0750`, configuration `root:cerbix-relay 0640`.
- The only capability is `CAP_NET_BIND_SERVICE`, granted through systemd
  `AmbientCapabilities=` and `CapabilityBoundingSet=`, not file capabilities.
  No `CAP_NET_ADMIN`/`CAP_NET_RAW`; the host privileged-port threshold is not
  lowered. `net.ipv4.ip_nonlocal_bind=0` is an operational precondition that the
  relay checks and never sets.
- The example unit (`deploy/systemd/`) applies systemd sandboxing compatible with
  the transport and has no `[Install]` section until the M4.2 firewall and
  interface readiness dependencies exist; `network-online.target` is not such a
  proof. Details and omitted directives: [deployment](../deployment.md).

## Consequences

Deployment acceptance must cover the entire host ruleset, activation order,
restart/persistence, and existing services. Experimental installation details
are not universal requirements. No production modification follows from this
ADR alone. The M4.1 privilege model is verified only in a disposable Linux ARM64
container; target-kernel privilege and fail-closed validation are not claimed.
