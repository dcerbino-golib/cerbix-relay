# Linux UDP transport (M3.1)

`internal/transport` is the datagram layer between the kernel and the pure
`service.Coordinator`. It opens an explicit IPv4 UDP socket topology, turns
`recvmsg` results into kernel-attested `policy.Metadata`, and sends claimed
`service.Dispatch` values with one nonblocking `sendmsg`. It does not parse
SSDP/WoL, authorize traffic, run an event loop, retry, or administer the host.

Sockets are implemented only on Linux (`transport_linux.go`). Topology,
control-message parsing, metadata validation, endpoint selection and outcome
mapping are portable and tested on every platform; on other systems `Open`
validates the configuration and returns `ErrUnsupported`. One package with
build-constrained files is used instead of a separate `transport/linux`
package so the portable contract and its tests stay in one place.

## Topology

`Topology(Config)` validates the configuration and derives sockets only for
enabled capabilities: Search (SSDP enabled and some device ST), Notify (some
device NT and NTS) and Wake (WoL enabled and some device MAC). An inert
configuration yields `ErrConfig`. No interface is discovered: the configured
name is resolved to its index at `Open`, which also requires the configured
address/prefix on that interface and the multicast/broadcast flags needed.

| Socket | Bind | Membership | Ingress role | Egress |
|---|---|---|---|---|
| client-ssdp (Search on) | 239.255.255.250:1900 | group on client | SearchIngress | Response unicast, Notify multicast |
| client-ssdp (Notify only) | client.address:1900 | none | none | Notify multicast |
| device-ssdp | 239.255.255.250:1900 | group on device | NotifyIngress | none |
| device-query | device.address:query_port | none | QueryIngress | Search multicast |
| client-wake | client.broadcast:9 | none | WakeIngress | none |
| device-wake | device.address:ephemeral | none | none | Wake directed broadcast |

At most five sockets exist. Binds are exact: there is no wildcard bind, and no
fallback to another interface, address or port. If any step fails, every socket
already opened is closed in reverse order and no partial topology is returned.

Socket options (all unprivileged):

- `SO_REUSEADDR`: only on the two group:1900 sockets. Another process holding an
  exclusive 1900 bind makes `Open` fail closed.
- `IP_PKTINFO`: on ingress sockets.
- `SO_RXQ_OVFL`: on ingress sockets (M4.2, F3); no privilege needed.
- `IP_MULTICAST_ALL=0`: on group sockets, so each socket receives only the
  group it joined on its own interface.
- `IP_ADD_MEMBERSHIP`: `ip_mreqn` with the address and ifindex.
- `IP_MULTICAST_LOOP=0`: on all sockets.
- `IP_MULTICAST_IF` and `IP_MULTICAST_TTL=ssdp.multicast_ttl`: on Search and Notify egress.
- `SO_BROADCAST`: on device-wake only.
- `SO_RCVBUF` at the kernel minimum: on egress-only sockets, which are never read.

No `SO_BINDTODEVICE`, raw socket, forwarding or host setting is used.

Privileges: the only privileged operation is binding UDP port 9, which needs
`CAP_NET_BIND_SERVICE` or `net.ipv4.ip_unprivileged_port_start` ≤ 9. Ports 1900
and `query_port` (≥ 1024) need none. Root is not assumed. A Linux namespace test
showed that a capability-less uid opens the full topology when the start is 0,
and fails only `client-wake: bind: permission denied` when it is 1024. Final
capability configuration on the target kernel belongs to M4.

## Ingress

`Socket.Receive` uses `recvmsg(MSG_TRUNC)` through the Go runtime poller and
validates the result in this order. Every failure is a `Rejection` with a closed
code; the datagram is consumed and the socket stays usable.

1. `MSG_CTRUNC`: control-truncated.
2. `MSG_TRUNC` or a length above the role limit: truncated. The limits are
   `limits.ssdp_datagram_bytes` (at most 8192) for SSDP and 113 for WoL.
3. Zero length: empty.
4. Control data must hold exactly one `IP_PKTINFO` of exact length with a
   positive ifindex and at most one `SO_RXQ_OVFL` (4 bytes), in either order.
   Anything missing, duplicated, unexpected or malformed is rejected. The parser follows the Linux `cmsghdr` ABI for 32- and 64-bit words.
5. The kernel ifindex must equal the configured interface's index.
6. The header destination (`ipi_addr`) must be the role's address: the group,
   `device.address` or `client.broadcast`. The destination port is the bound port.
7. The source must be an IPv4 `sockaddr_in`, not unspecified, multicast or
   limited broadcast, with a nonzero port.
8. Origin: the kernel is asked whether the source belongs to this namespace by
   binding a transient socket to `source:0`. Success means Local, `EADDRNOTAVAIL`
   means NonLocal, anything else means Unknown, and loopback is Local. Local and
   Unknown are rejected (anti-loop). `Open` refuses to run when
   `net.ipv4.ip_nonlocal_bind` is not 0, because the probe would then be
   meaningless. With the default `accept_local=0` the kernel already drops
   foreign frames carrying a local source address; the probe is defense in
   depth. It costs one socket/bind/close per datagram that passes steps 1–7.

The resulting `Metadata` carries the socket's route, role and side, the
configured interface name, the source, the destination, the length,
`Complete` and `NonLocal`. Policy then applies D2 (subnets, client sources,
local-source exclusion), which this layer does not replace. IPv4 addresses and
interface metadata are not authentication: on-link spoofing remains possible.

`Payload` aliases the socket's own `RecvLimit` buffer and is valid until the
next `Receive` on that socket. Use one reader per socket. `SetReadDeadline` and
`Close` unblock a pending `Receive`; after Close it returns `ErrClosed`.

## Egress

`Transport.Send(Dispatch, now)` accepts only a Coordinator-claimed `Dispatch`.
There is no exported send of arbitrary bytes or endpoints.

1. The unique socket is selected by exact match of side, interface, source
   address and port (fixed or ephemeral), TTL and destination class:
   - Search: group from `query_port` on device-query.
   - Notify: group from 1900 on client-ssdp.
   - Response: an on-link client host, not the network, broadcast or self
     address, from 1900.
   - Wake: `device.broadcast:9` from an ephemeral port.
   No match means NotSent with `ReasonEndpoint`, including for disabled classes.
2. The payload is copied unchanged into one transport scratch buffer sized to
   the largest datagram limit. Empty or oversized payloads are NotSent.
3. `sendmsg` carries an `IP_PKTINFO` with the configured ifindex (forced egress
   interface) and the source address. Destinations need no gateway, so there is
   no routing fallback.
4. Inside the poller callback, immediately before the syscall, `now()` is
   sampled. A sample ≥ `Deadline()` aborts with NotSent (`ReasonDeadline`) and no
   syscall. Otherwise exactly one `sendmsg(MSG_DONTWAIT)` runs. The transport
   never waits for writability and never retries.

`SendResult.Outcome()` produces the Coordinator fact:

| Situation | Outcome |
|---|---|
| No syscall: closed, endpoint, payload or deadline | NotSent, `AttemptKnown=false` |
| Full datagram written | Accepted (local UDP acceptance only) |
| Fewer bytes written | Indeterminate |
| EAGAIN, ENOBUFS, ENOMEM, EMSGSIZE, ENETUNREACH, EHOSTUNREACH, ENETDOWN, EHOSTDOWN, ENODEV, ENXIO, EADDRNOTAVAIL, EACCES, EPERM (e.g. netfilter), EINVAL, EBADF, EDESTADDRREQ, ENOTCONN, EAFNOSUPPORT, EOPNOTSUPP | FailedSend |
| EINTR or any other errno or error | Indeterminate |

Every attempted result keeps `AttemptKnown=true` with the authentic sample as
`AttemptAt`. An attempted syscall is never reported as NotSent, and the time is
never clamped or backdated. A datagram the kernel accepts can still be lost
later; Accepted is not delivery. Once Send returns, the transport retains no
reference to the payload.

## Resources and ownership

- At most five sockets.
- One receive buffer per ingress socket: at most 2×8192 + 8192 + 113 bytes.
- One send scratch buffer (at most 8192 bytes) and small fixed control buffers.
- No goroutine, timer, queue or cache inside the package.
- One transient descriptor per origin probe.

`Send` and `Close` belong to the single Coordinator owner (T1). `Receive` runs
on at most one reader per socket. An interface whose index changes after `Open`
(for example a VLAN that is recreated) is rejected on ingress
(`RejectInterface`) and fails on egress (`FailedSend`). Recovering requires a
restart.

Since M4.2:

- `Open` also requires each interface to be administratively up (`IFF_UP`;
  carrier is not required).
- `CheckTopology` re-resolves every interface. It reports a missing, replaced
  (different index) or down interface, a changed address or
  `ip_nonlocal_bind≠0` as an error wrapping `ErrTopologyChanged`. It belongs to
  the owner, like `Send`.
- **Kernel drops (F3).** When the kernel attaches `SO_RXQ_OVFL` to a received
  datagram with intact control data (even one rejected afterwards), the socket
  folds the cumulative uint32 into a uint64 total using modular differences.
  `KernelDrops` reads that total and is safe to call from any goroutine.
  Truncated or malformed control data is never used for the count.

## Tests and remaining work

The portable tests use synthetic facts and a fake socket. `transport_linux_test.go`
adds kernel tests. `testdata/netns.sh` runs them only inside a disposable
namespace: it creates veth pairs with documentation addresses, injects and
captures real frames through `AF_PACKET` on the peers, and takes a link down
to observe an attempted failure.

M3.2 provides these in [`internal/relay`](../relay/README.md):

- the single owner loop: readers to Coordinator ingress, then
  `ClaimOnce`→`Send`→`Started`/`Outcome`/`Returned`/`Closure`;
- reading `Endpoint()` before any retirement;
- Wake-driven timers instead of polling;
- shutdown and fault handling;
- logging of rejection counters without payloads.
