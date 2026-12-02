# ADR-0002: Application relay instead of bridging

Status: Accepted; pure components implemented, relay transport pending.
Date: 2026-12-01

## Context

Discovery multicast and wake broadcasts do not automatically follow existing
unicast reachability across VLANs. Extending an entire broadcast domain would
provide substantially broader connectivity than this use case requires.

## Decision

Relay only explicitly authorized SSDP and WoL messages, with IPv4, one configured
pair of interfaces, explicit flow directions, and multiple permitted devices.
The protocol components are independently enabled.

Do not bridge Ethernet, provide generic IP forwarding, proxy HTTP/TCP sessions,
or manage the host network automatically.

## Consequences

Existing unicast connectivity remains the network gateway's responsibility.
There is no implicit relay of all multicast, discovery types, or VLANs. Future
protocols or broader topologies require separate design review and bounded policy.

## M1 consolidation (2026-12-02)

The decision above remains the intended runtime boundary. Implemented codecs,
validators and preflight are pure components, not an operating inter-VLAN relay.
No bridging, generic forwarding or host management is introduced. See the
[implementation map](../functional-spec.md).
