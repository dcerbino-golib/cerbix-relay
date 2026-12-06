# Deployment (M4.1–M4.2: identity, systemd, firewall guard, interfaces)

Status: M4.2 example, **not production ready**. Installation, upgrade and
rollback (M4.3) do not exist yet. Nothing here has been verified on a Raspberry
Pi, its kernel, its systemd or its NetworkManager; all evidence comes from
disposable Linux ARM64 containers.

Files (all synthetic, documentation addresses only):

- [`deploy/systemd/cerbix-relay.service`](../deploy/systemd/cerbix-relay.service):
  the relay unit, bound to the guard and interface units.
- [`deploy/systemd/cerbix-relay-guard.service`](../deploy/systemd/cerbix-relay-guard.service):
  loads the persistent nftables guard; it has no `ExecStop`.
- [`deploy/systemd/cerbix-relay-interfaces.service`](../deploy/systemd/cerbix-relay-interfaces.service):
  activates the protected VLAN profiles through NetworkManager.
- [`deploy/systemd/cerbix-relay.sysusers`](../deploy/systemd/cerbix-relay.sysusers):
  `systemd-sysusers` definition of the service identity.
- [`deploy/nftables/cerbix-relay.nft`](../deploy/nftables/cerbix-relay.nft):
  guard generated from `configs/example.json` (a golden test keeps it current).
- [`deploy/libexec/cerbix-relay-ready`](../deploy/libexec/cerbix-relay-ready) and
  [`deploy/libexec/cerbix-relay-nm`](../deploy/libexec/cerbix-relay-nm): bounded
  readiness check and NetworkManager activation (POSIX `sh`).
- [`deploy/networkmanager/`](../deploy/networkmanager/): example manually
  activated VLAN profiles and `interfaces.env`.

## Service identity

A static system user and group, both named `cerbix-relay`. Install the sysusers
file as `/usr/lib/sysusers.d/cerbix-relay.conf` and run `systemd-sysusers`.
It allocates a system UID/GID, uses home `/`, the distribution's `nologin`
shell and a locked password. `DynamicUser=` is not used, so the configuration
can be group-readable by a stable identity.

The service owns no file. It needs no persistent writable state, no runtime or
cache directory and no PID file; logs go to journald.

## Filesystem layout and permissions

| Path | Owner | Mode |
|---|---|---|
| `/usr/local/bin/cerbix-relay` | `root:root` | `0755` |
| `/etc/cerbix-relay/` | `root:cerbix-relay` | `0750` |
| `/etc/cerbix-relay/config.json` | `root:cerbix-relay` | `0640` |
| `/etc/cerbix-relay/guard.nft` | `root:root` | `0644` |
| `/etc/cerbix-relay/interfaces.env` | `root:root` | `0644` |
| `/usr/local/libexec/cerbix-relay/cerbix-relay-ready`, `cerbix-relay-nm` | `root:root` | `0755` |

The service user can read the configuration but cannot write it, its directory
or the executable. Other unprivileged users cannot read the configuration. Keep
real configurations out of the repository; `configs/example.json` is synthetic.
Installing these files, and upgrade and rollback, are M4.3 tasks.

## Capability model

| Capability | Set | Why |
|---|---|---|
| `CAP_NET_BIND_SERVICE` | bounding and ambient | Bind the Wake ingress port (9 by default) below `net.ipv4.ip_unprivileged_port_start` |
| everything else | none | Not needed |

Not granted: `CAP_NET_ADMIN`, `CAP_NET_RAW` or any other capability. The relay
uses only IPv4 UDP sockets with `SO_REUSEADDR`, `IP_PKTINFO`, `SO_RCVBUF`
(clamped by the kernel, not forced), multicast options, `IP_ADD_MEMBERSHIP` and
`SO_BROADCAST`, none of which needs a capability. Interface lookup uses
rtnetlink (`AF_NETLINK`). An SSDP-only configuration needs no capability at all.

Prefer systemd `AmbientCapabilities=` over file capabilities (`setcap`): the
privilege exists only inside the unit, and an upgrade cannot silently lose or
keep it. Do not lower `net.ipv4.ip_unprivileged_port_start` instead; it would
affect every process on the host.

### Host preconditions (not managed by the relay)

- `net.ipv4.ip_nonlocal_bind=0`. The relay reads it at startup and refuses to
  start otherwise (exit 1), because the origin of received packets could not be
  verified. Neither the relay nor the unit changes sysctls.
- `net.ipv4.ip_unprivileged_port_start` stays at its default (1024).
- The configured interfaces exist and carry the configured address and prefix
  before startup; otherwise the relay exits 1 and opens no socket.

## systemd unit

| Directive | Value | Rationale |
|---|---|---|
| `Type=` | `exec` | Started only when the executable runs; the relay does not notify readiness |
| `User=`, `Group=` | `cerbix-relay` | Dedicated non-root identity |
| `ExecStartPre=` | `+cerbix-relay-ready`, then `--check-config --config …` | Refuses to start without the live guard and ready interfaces (as root, read-only); rejects an invalid configuration |
| `BindsTo=`, `After=` | guard and interface units | See [Firewall and interface lifecycle](#firewall-and-interface-lifecycle) |
| `[Install]` | `WantedBy=multi-user.target` | Enableable since M4.2 |
| `ExecStart=` | `--config /etc/cerbix-relay/config.json` | Fixed configuration path |
| `Restart=` | `on-failure`, `RestartSec=5s` | Recovers from operational failures |
| `StartLimitIntervalSec=`, `StartLimitBurst=` | `300`, `5` | At most 5 starts in 5 minutes, then the unit stays failed |
| `RestartPreventExitStatus=` | `2` | The main process never restarts for an invalid configuration |
| `KillSignal=`, `TimeoutStopSec=` | `SIGTERM`, `15s` | Orderly shutdown; SIGKILL after the timeout |
| `StandardOutput=`, `StandardError=` | `journal` | Structured logs, without payloads by default |
| `UMask=` | `0077` | No file is expected to be created |

Hardening applied: `NoNewPrivileges`, `CapabilityBoundingSet`,
`AmbientCapabilities`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`,
`ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
`ProtectProc=invisible`, `RestrictSUIDSGID`, `RestrictNamespaces`,
`RestrictRealtime`, `RestrictAddressFamilies=AF_INET AF_NETLINK`,
`LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`
and `RemoveIPC`.

Intentionally omitted:

- `PrivateNetwork=`: the relay needs the host VLAN interfaces.
- `PrivateUsers=`: capabilities in a private user namespace do not apply to the
  host network namespace, so binding port 9 would fail.
- `ProcSubset=pid`: it hides `/proc/sys`, and the relay must read
  `/proc/sys/net/ipv4/ip_nonlocal_bind`.
- `SystemCallFilter=`: no allowlist has been validated against the Go runtime on
  the target kernel; adding one is future work, verified on the target.
- `IPAddressAllow=`/`IPAddressDeny=`: network filtering belongs to the external
  firewall (M4.2) and would need real addresses.
- `DynamicUser=`: see Service identity.
- `RestrictAddressFamilies=` without `AF_NETLINK`: tested, startup fails because
  interface lookup uses rtnetlink.

## Startup and shutdown

- An invalid configuration makes `ExecStartPre` exit 2; the relay never starts
  and opens no socket. systemd's `RestartPreventExitStatus=` applies only to the
  main process, so `Restart=on-failure` repeats the check until the start limit
  (5 in 5 minutes), then the unit stays failed.
- A missing interface or address, a refused bind, `ip_nonlocal_bind≠0` or a
  Coordinator fault exits 1. systemd restarts it at most 5 times in 5 minutes.
- `systemctl stop` sends SIGTERM; the relay closes its sockets, logs its
  counters and the Wake termination summary, and exits 0.
- A runtime topology change (see [Interface failure at runtime](#interface-failure-at-runtime-f2))
  exits 1. The `ExecStartPre` readiness check then refuses every restart until
  the guard and the interfaces are valid again.

## Persistent nftables guard

The guard is an external firewall table, `table inet cerbix_relay`, generated
from the validated configuration and loaded by its own unit. The relay never
reads or changes nftables.

```sh
cerbix-relay --print-nftables --config /etc/cerbix-relay/config.json > guard.nft
# review, then install as /etc/cerbix-relay/guard.nft (root:root 0644)
```

`--print-nftables` validates the configuration exactly like `--check-config` and
writes the ruleset to stdout; an invalid configuration exits 2 and prints
nothing, an inert one exits 2 ("no guard to generate"). The example in
[`deploy/nftables/cerbix-relay.nft`](../deploy/nftables/cerbix-relay.nft) is
generated from `configs/example.json`.

### Rules

Base chains at priority `filter - 10` with `policy accept` send only traffic of
the two protected interfaces into the protected chains, so the guard never
changes traffic of the management interface, Tailscale, Docker or any other
interface. In nftables a drop in any table is final while an accept is not, so
the guard can only remove traffic: rules of other tables still apply to what it
accepts.

| Hook | Protected interfaces | Accepted | Everything else |
|---|---|---|---|
| input | client, device | client M-SEARCH from `client_sources` to 239.255.255.250:1900; device NOTIFY from the configured devices to the group; device responses from those devices to `device address:query_port`; client Wake from `client_sources` to the client broadcast address and Wake port; IGMP; DHCP replies only on interfaces listed in `dhcp_interfaces` | counted drop; IPv6 dropped |
| forward | in or out | nothing | counted drop |
| output | client, device | packets of uid `cerbix-relay` with the exact relay source address and port and destination; IGMP; DHCP requests only on `dhcp_interfaces` | counted drop; IPv6 dropped |

- Rules list only the families of messages enabled in the configuration
  (SSDP-only and Wake-only topologies produce fewer rules).
- The empty set `dhcp_interfaces` exists for profiles that obtain their address by
  DHCP; the example profiles use static addresses. To opt in, add the elements
  **in `guard.nft` itself** (`elements = { "client0" }` inside the set) and reload
  the guard unit. The table comment is unchanged, so the readiness check still
  accepts the table, and every atomic reload keeps the elements. An element
  added at runtime with `nft add element` is lost at the next reload, and
  regenerating `guard.nft` with `--print-nftables` drops the opt-in, so repeat
  it after every regeneration. The DHCP lease must still give the exact
  configured address and prefix, or readiness fails. ARP is not filtered by an
  `inet` table and is not affected.
- Other processes on the host cannot send through the protected interfaces;
  root processes are not exempt (the `meta skuid` match is the relay identity).
- The table comment `cerbix-relay guard sha256:<digest>` identifies the generated
  text. The readiness check compares it with the ruleset generated from the
  current configuration, so a configuration changed without reloading the guard
  is refused. It is a label, **not an integrity check** of the live rules:
  rules edited inside the table keep the comment, and anyone able to load
  rules can copy it.

### Atomic updates and failure behavior

The file begins with `table inet cerbix_relay` / `delete table inet
cerbix_relay` and then defines the table. `nft -f` applies a file as one
transaction: the table is created if missing, replaced otherwise, and a file
with any error (syntax, unknown user, failure late in the file) is rejected as a
whole while the previous table stays active. Repeated loads are idempotent. The
file never flushes the ruleset, never deletes another table and never changes
a global policy or a sysctl (including forwarding).

`cerbix-relay-guard.service` is a `oneshot` with `RemainAfterExit=yes`,
`ExecStart=` and `ExecReload=` both `nft -f /etc/cerbix-relay/guard.nft`, and
**no `ExecStop`**. Stopping or failing the guard unit, stopping or crashing the
relay and restarting either keep the table loaded; only an explicit
administrative `nft delete table inet cerbix_relay` removes it, and it should be
done only after `cerbix-relay-interfaces.service` is stopped and the VLANs are
down. A failed reload leaves the previous rules active and the unit's previous
state unchanged.

Limitations: the guard does not protect against a privileged administrator, who
can delete or edit the table. The digest identifies generated text, not the
live rules: a manual edit inside the table is not detected. A table deleted
while the relay runs is detected only at the next start (the relay cannot read
nftables and has no `CAP_NET_ADMIN`). Persistence across reboot comes from the
guard unit loading at early boot, not from the kernel; it has not been tested on
a real reboot.

## Firewall and interface lifecycle

```text
sysinit.target
 └─ cerbix-relay-guard.service      oneshot, no ExecStop, DefaultDependencies=no,
      │                             Before=network-pre.target, WantedBy=sysinit.target
      │ BindsTo + After
 cerbix-relay-interfaces.service    oneshot; After/Wants NetworkManager.service
      │   ExecStartPre  cerbix-relay-ready --guard-only
      │   ExecStart     cerbix-relay-nm up
      │   ExecStartPost cerbix-relay-ready
      │   ExecStopPost  cerbix-relay-nm down
      │ BindsTo + After (and BindsTo + After the guard)
 cerbix-relay.service               WantedBy=multi-user.target
          ExecStartPre=+ cerbix-relay-ready, then --check-config, then the relay
```

- **Guard first.** The guard loads before `network-pre.target`, so before
  NetworkManager brings up connections. The interface unit's `ExecStartPre`
  checks the live table, not the unit's active state.
- **VLAN activation.** The protected VLAN profiles must be manually activated
  (`connection.autoconnect=no`); NetworkManager never brings them up by itself.
  `cerbix-relay-nm up` refuses a profile whose interface name is not in the live
  guard or that has autoconnect enabled, activates the profiles in order and, if
  one fails, deactivates all of them (partial activation reconciled to "all
  down") and fails the unit. `down` deactivates only the listed profiles.
- **Guard failure.** If the guard fails to load, `BindsTo=` prevents the
  interface and relay units from starting: no VLAN is activated and no relay
  runs. Stopping the guard unit stops both dependents (the VLANs are
  deactivated) while the table stays loaded.
- **Relay start.** `BindsTo=` both units plus the root `ExecStartPre=+` readiness
  check (live guard carrying the identifier of the current configuration, all three hooks,
  `ip_nonlocal_bind=0`, each interface up with its exact address/prefix, bounded
  at 15 s). A manual `systemctl start`, a restart and `Restart=on-failure` all
  pass through the check; `--job-mode=ignore-requirements` was also refused.
- **Relay stop or crash** does not touch the guard or the VLANs.
- **Management networking** is independent: no unit orders against, binds to or
  restarts NetworkManager connections other than the listed profiles, and
  `network-online.target` is not used as a readiness proof.
- **Shutdown.** The relay stops first (reverse ordering), then the interface unit
  deactivates the profiles; the guard has no stop action, so the table remains
  until the kernel stops.

Install `cerbix-relay-guard.service` and `cerbix-relay.service` with `systemctl
enable`; the interface unit is pulled in by the relay. The readiness script
generates the expected ruleset as the service user through `setpriv` (util-linux).
The installation itself, file ownership and rollback are M4.3.

## Interface failure at runtime (F2)

The relay checks its topology on the owner goroutine every `TopologyInterval`
(1 s) and immediately after an attempted send fails with `ENODEV`, `ENXIO`,
`ENETDOWN`, `EADDRNOTAVAIL` or `ENETUNREACH` (after that outcome is recorded).
A check fails when an interface is missing, has been replaced (different index),
is administratively down, lacks the exact configured IPv4 address/prefix, or when
`ip_nonlocal_bind` is no longer 0. A failure closes the transport, logs
"interface topology changed" and exits 1; there is no rebinding or fallback. The
restart is gated by the readiness check above, so the relay does not resume
until the topology is valid again.

Detection is not instantaneous or atomic: a change is seen within about one
interval (measured ~1.0 s for removal; ~4 ms for a link-down detected by a failed
send), and packets received or sent in that window follow the old state.
Carrier loss (`IFF_RUNNING`) alone is not treated as a topology change.

## Kernel receive-queue drops (F3)

Each ingress socket enables `SO_RXQ_OVFL`. The kernel then attaches its
cumulative per-socket drop count (a uint32) to received datagrams. The relay
converts it with modular differences into a 64-bit total per socket role, so a
wraparound is counted correctly. These drops are kept apart from malformed
packets, policy denials, rate denials and send outcomes.

- A warning "kernel receive queue drops" is logged when a role's total reaches a
  new power of two; the counters (`client_ssdp`, `device_ssdp`, `device_query`,
  `client_wake`) are part of the summary logged at shutdown. No per-packet log.
- Drops become visible only with the next datagram received on that socket; a
  drop at the end of a burst stays invisible until traffic resumes.
- Only drops caused by a full socket receive queue are counted; drops elsewhere
  (NIC, IP layer, firewall) are not attributable to a socket.
- `RcvbufErrors` in `/proc/net/snmp` and the drop column of `/proc/net/udp` are
  host- or namespace-wide diagnostic evidence only.
- The option needs no privilege. Control data that is truncated or malformed is
  not trusted for the counter.

## Migration from an existing guard (conceptual; performed in M4.3/M5)

An existing hand-made guard whose unit deletes its table in `ExecStop` loses
protection whenever the unit stops. Replacing it must never open a window:

1. Load the new `inet cerbix_relay` table first (it coexists with the old one;
   both can only drop).
2. Switch the VLAN profiles to manual activation and to the
   `cerbix-relay-interfaces.service` dependency chain.
3. Only then remove the old table and its unit's auto-deletion, explicitly.
4. Keep the management interface, its default route and existing Tailscale and
   Docker rules untouched; check the whole ruleset before and after.
5. Do not enable a distribution `nftables.service` whose configuration flushes
   the ruleset; it would remove every table, including Docker's and Tailscale's.

The exact procedure, its rollback and its verification on the target are M4.3/M5.

## Verification status (M4.1)

Verified in a disposable Docker Desktop Linux ARM64 container (Debian trixie,
systemd 257, kernel 7.0 linuxkit; privileged container, `--network none`,
synthetic veth pairs with documentation addresses):

- `systemd-analyze verify` passes and `systemd-analyze security` rates the unit
  3.0 ("OK").
- `systemd-sysusers` creates the locked identity; the permission model above holds.
- The real unit runs full SSDP Search/Response and Wake (3 standard frames) with
  `CapEff`, `CapPrm`, `CapBnd` and `CapAmb` all equal to `CAP_NET_BIND_SERVICE`
  only, `NoNewPrivs` set and read-only `/etc` and `/usr` in the sandbox. Builds
  with Go 1.27.4 and Go 1.26.0 behave the same.
- Without the ambient capability, the bind of port 9 fails (`permission
  denied`, exit 1), and restarts stop at the start limit.
- Invalid configuration, missing address, orderly stop and restart after recovery
  behave as described above.

Not verified: the Raspberry Pi kernel and its systemd version, boot ordering, the
firewall guard and interface readiness, reboot persistence and unprivileged
(non-`--privileged`) container behavior. Running the unit on the target remains
a Raspberry Pi verification obligation.

## Verification status (M4.2)

Verified in a disposable Docker Desktop Linux ARM64 container (Debian trixie,
systemd 257, nftables 1.1.3, NetworkManager 1.52.1, kernel 7.0 linuxkit;
privileged, `--network none`, udev inactive, NetworkManager managing synthetic
VLANs on a veth parent, documentation addresses only), with Go 1.27.4 and
Go 1.26.0 builds:

- `systemd-analyze verify` passes for the three units.
- Repeated guard start, restart and reload give one identical table; syntax
  errors, an unknown user and a late error are rejected with the previous table
  unchanged; unrelated tables are untouched; stopping the guard keeps the table.
- Guard missing or failed: no VLAN activation and no relay. Ordered start
  guard → interfaces → relay; the relay runs as the service user with only
  `CAP_NET_BIND_SERVICE` and `NoNewPrivs`.
- Authorized SSDP and Wake pass; unauthorized input and forwarding are dropped
  (counters increase); another process cannot send through the protected
  interfaces (`EPERM`).
- Relay stop, SIGKILL with automatic restart and manual restart keep the table;
  readiness refuses a start without the live table; an unprotected profile name,
  autoconnect and partial activation are refused or reconciled.
- Interface removal (detected in ~1.0 s), replacement and address removal make the
  relay exit 1; restarts are refused until the interfaces are valid again.
- A Wake flood produced kernel receive-queue drops that the relay reported for
  `client_wake`, equal to the namespace-wide `/proc/net/udp` drop count.

Not verified: the Raspberry Pi kernel, systemd and NetworkManager, real reboot
and boot ordering with udev, a non-privileged environment, coexistence with the
real Tailscale and Docker rules, and the migration from an existing guard.
