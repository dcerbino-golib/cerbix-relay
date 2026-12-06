# Deployment (M4.1: identity, capabilities, systemd)

Status: M4.1 example, **not production ready**. The firewall guard and the
interface/VLAN readiness contract (M4.2) and the installation, upgrade and
rollback procedures (M4.3) do not exist yet. Nothing here has been verified on a
Raspberry Pi or its kernel.

Files:

- [`deploy/systemd/cerbix-relay.service`](../deploy/systemd/cerbix-relay.service):
  example unit, intentionally without an `[Install]` section.
- [`deploy/systemd/cerbix-relay.sysusers`](../deploy/systemd/cerbix-relay.sysusers):
  `systemd-sysusers` definition of the service identity.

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
| `ExecStartPre=` | `--check-config --config …` | Rejects an invalid configuration before the relay starts |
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
- The relay does not detect interface removal at runtime (F2, M4.2).

## External firewall and interface dependency

The relay must not run unless the persistent fail-closed firewall guard is
loaded and the configured interfaces are ready. That contract is M4.2. Until
then the unit:

- has **no `[Install]` section**, so it cannot be enabled at boot;
- orders after `network-online.target` only as a convenience.
  `network-online.target` does **not** prove that the firewall guard or the VLAN
  interfaces are ready;
- reserves the place where M4.2 must add `Requires=`/`After=` (or `BindsTo=`)
  dependencies on the firewall guard and interface readiness units.

The firewall must protect the host independently of the relay, including while
it is stopped or crashed and during reboot ([ADR-0006](adr/ADR-0006-security-firewall.md)).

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
