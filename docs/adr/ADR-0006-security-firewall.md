# ADR-0006: Security, privileges, and firewall ownership

Status: Accepted design; implementation has not started.
Date: 2026-12-01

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

## Consequences

Deployment acceptance must cover the entire host ruleset, activation order,
restart/persistence, and existing services. Experimental installation details
are not universal requirements. No production modification follows from this
ADR alone, and no privilege or fail-closed validation is claimed completed.
