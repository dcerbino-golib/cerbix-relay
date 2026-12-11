# Deployment (M4: identity, systemd, firewall guard, interfaces, installation)

Status: implemented deployment, with maintainer-reported RC2 Raspberry Pi validation
on Debian 13.8 ARM64. The maintainer observed guard-before-VLAN boot ordering,
automatic crash restart and manual recovery after interface loss; see
[testing](testing.md#m5-owner-confirmed-raspberry-pi-validation). Historical M4
container results below remain distinct from that hardware evidence. v0.1.0
preserves the tested RC2 runtime behavior.

Procedures: [build and distribution](#build-and-distribution),
[installation](#installation), [activation](#activation), [upgrade](#upgrade),
[rollback](#rollback), [uninstall](#uninstall),
[private configuration](private-configuration.md) and the
[migration runbook from a PoC deployment](migration-from-poc.md).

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
- [`deploy/build-dist.sh`](../deploy/build-dist.sh): builds the Linux ARM64
  distribution (run on the development machine).
- [`deploy/cerbix-relay-deploy`](../deploy/cerbix-relay-deploy): installation
  helper (run as root on the target, from the distribution).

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
| `/etc/systemd/system/cerbix-relay*.service` | `root:root` | `0644` |
| `/usr/lib/sysusers.d/cerbix-relay.conf` | `root:root` | `0644` |
| `/var/backups/cerbix-relay/` (installation backups) | `root:root` | `0700` |

The service user can read the configuration but cannot write it, its directory
or the executable. Other unprivileged users cannot read the configuration. Keep
real configurations out of the repository; `configs/example.json` is synthetic.
Installing these files is described in [Installation](#installation); see also [Upgrade](#upgrade) and [Rollback](#rollback).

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
  DHCP; the example profiles use static addresses. See [DHCP opt-in](#dhcp-opt-in).
  ARP is not filtered by an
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

### DHCP opt-in

Only for a protected interface that obtains its address by DHCP (with a
reservation that always gives the configured address and prefix):

1. Add one line inside the set in `/etc/cerbix-relay/guard.nft`, right after
   `type ifname`: `elements = { "client0" }` (or `{ "client0", "device0" }`).
2. Run `systemctl reload cerbix-relay-guard`.

The table comment is unchanged, so the readiness check still accepts the
table, and every atomic reload keeps the elements. `cerbix-relay-deploy
apply-config` carries this line into every regenerated `guard.nft`. It refuses
a malformed line, or a name that is not a protected interface of the new
configuration. A plain `--print-nftables` regeneration, or `nft add element`
at runtime, does not keep the opt-in. The lease must still give the exact
configured address, or readiness fails.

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

Enable `cerbix-relay-guard.service` and `cerbix-relay.service`; the interface unit
has no `[Install]` section and is pulled in by the relay. The readiness script
generates the expected ruleset as the service user through `setpriv`
(util-linux). Installation and activation are described below.

The guard unit is a `oneshot` with `RemainAfterExit=yes`. Once started it stays
"active" even if its table is later deleted by hand, and `systemctl start` on an
active unit does nothing. Load the table with `systemctl restart
cerbix-relay-guard`, which works in every state, or with `reload` while the unit
is active. The readiness check catches a stale unit, because it refuses to start
the relay, but it cannot load the table.

## Interface failure at runtime (F2)

The relay checks its topology on the maintainer goroutine every `TopologyInterval`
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

## Build and distribution

On the development machine (macOS or Linux), from a clean checkout of the
commit to deploy:

```sh
./deploy/build-dist.sh v0.1.0     # from the approved clean commit; no tag is created
```

It needs only the Go toolchain (the module's minimum or later), `git`, `tar` and
`sha256sum` or `shasum`. It refuses a dirty tree (`CERBIX_ALLOW_DIRTY=1`
overrides it for development builds only) and never creates a tag or release.

- **Executable:** `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath
  -buildvcs=true -ldflags "-X main.version=VERSION"`. It is static. Go records
  the commit and a `-dirty` marker, shown by `cerbix-relay --version`. The same
  commit and Go version produce byte-identical executables (verified by
  building twice).
- **Output in `dist/`** (ignored by Git):
  - `cerbix-relay-VERSION-linux-arm64/` and its `.tar.gz`;
  - `cerbix-relay-VERSION-linux-arm64.tar.gz.sha256` for the archive.

### Distribution contents

| Path in the distribution | Purpose |
|---|---|
| `bin/cerbix-relay` | Executable (linux/arm64, static) |
| `deploy/cerbix-relay-deploy` | Installation helper |
| `deploy/libexec/cerbix-relay-ready`, `cerbix-relay-nm` | Readiness and NetworkManager scripts |
| `deploy/systemd/*.service`, `cerbix-relay.sysusers` | Units and service identity |
| `deploy/networkmanager/*` | Example VLAN profiles and `interfaces.env` |
| `deploy/nftables/cerbix-relay.nft` | Example guard (for review only; the real one is generated) |
| `configs/example.json` | Synthetic example configuration |
| `docs/deployment.md`, `configuration.md`, `private-configuration.md`, `migration-from-poc.md` | Procedures |
| `README.md`, `LICENSE`, `BUILDINFO` | Project, license, version/revision/toolchain |
| `SHA256SUMS` | SHA-256 of every other file |

### Verification before installation

Copy the archive and its `.sha256` file to the target, then:

```sh
sha256sum -c cerbix-relay-VERSION-linux-arm64.tar.gz.sha256
tar -xzf cerbix-relay-VERSION-linux-arm64.tar.gz
cd cerbix-relay-VERSION-linux-arm64 && sha256sum -c SHA256SUMS && cat BUILDINFO
```

The checksum detects transfer corruption. It is not a signature: transfer the
archive over a channel you trust (for example `scp` from the build machine), or
compare its checksum with the value printed by the build.

## Installation

**Assumptions.** Linux ARM64 (`aarch64`) with systemd (`systemd-sysusers`,
`ProtectProc=` and the other unit directives), nftables (`nft`),
NetworkManager (`nmcli`), util-linux `setpriv`, coreutils and `awk`. The protected
VLANs are NetworkManager profiles; the management interface stays outside
cerbix-relay. Root runs the steps; nothing is installed in a home directory.

1. **Verify** the distribution (above).
2. **Install the program files:** `deploy/cerbix-relay-deploy install`.
   - It verifies `SHA256SUMS` and the architecture.
   - It refuses to run while `cerbix-relay.service` is active.
   - It backs up any existing files, creates the identity with
     `systemd-sysusers`, and creates `/etc/cerbix-relay` (root:cerbix-relay 0750)
     and `/usr/local/libexec/cerbix-relay`.
   - It checks that the new executable runs (as the service user) and accepts an
     existing configuration.
   - It replaces the executable, scripts and units atomically (permissions in
     [Filesystem layout](#filesystem-layout-and-permissions)), then runs
     `systemctl daemon-reload`.
   - It never creates or overwrites the configuration, `guard.nft` or
     `interfaces.env`, never edits NetworkManager, never loads firewall rules
     and never enables or starts a unit.
3. **Prepare the profiles.** Either reuse existing VLAN profiles or install the
   examples, adapted, as `/etc/NetworkManager/system-connections/NAME.nmconnection`
   (root 0600), then run `nmcli connection reload`.
   - Each profile needs `connection.autoconnect=no`, the configured
     interface name and address, `ipv4.never-default=yes` and IPv6 disabled.
   - A reload does not activate profiles with autoconnect disabled.
   - Do not activate them by hand.
4. **List the profiles.** Run
   `install -m 0644 deploy/networkmanager/interfaces.env /etc/cerbix-relay/`,
   then set `CERBIX_RELAY_NM_PROFILES` to the profile names.
5. **Write the private configuration** following
   [private configuration](private-configuration.md), outside the repository.
6. **Install the configuration and the guard:**
   `deploy/cerbix-relay-deploy apply-config /path/to/config.json`.
   - It validates the file as the service user (`--check-config`).
   - It generates `guard.nft` from that same file, keeping any
     [DHCP opt-in](#dhcp-opt-in), and checks it with `nft -c`.
   - It backs up and atomically installs `config.json` (root:cerbix-relay 0640)
     and `guard.nft` (root:root 0644) together, so their identifiers match.
   - It does not load the guard unless the guard unit is already active.
7. **Review** `/etc/cerbix-relay/guard.nft` (interfaces, sources, devices, ports),
   then run `deploy/cerbix-relay-deploy status`.

Nothing is active after these steps; the host's networking and firewall are
unchanged.

## Activation

Activation is a separate, explicit decision:

```sh
systemctl enable cerbix-relay-guard.service
systemctl restart cerbix-relay-guard.service          # loads the guard table
/usr/local/libexec/cerbix-relay/cerbix-relay-ready --guard-only
systemctl enable cerbix-relay.service
systemctl start cerbix-relay.service                  # interfaces, readiness, relay
deploy/cerbix-relay-deploy status                     # units, identifiers, readiness
```

After a burst of failed starts systemd stops retrying (5 starts in 5 minutes,
counting manual starts). Fix the cause, then run `systemctl reset-failed
cerbix-relay` before starting again.

## Upgrade

General rules:

- Every replaced file is backed up first under
  `/var/backups/cerbix-relay/<timestamp>-<action>/`, which is never deleted
  automatically.
- Replacements are atomic.
- The helper never starts the relay; start it explicitly afterwards.
- The protected VLANs stay protected throughout: the guard table is only ever
  replaced in one `nft` transaction.

| Change | Procedure | Profiles must go down? |
|---|---|---|
| Executable only, or executable and units | Verify the new distribution, `systemctl stop cerbix-relay`, `<new>/deploy/cerbix-relay-deploy install`, then `systemctl start cerbix-relay` | No |
| New version generates a different guard identifier | `install` prints **ACTION REQUIRED**: run `apply-config /etc/cerbix-relay/config.json` before starting (the readiness check refuses to start the relay until then) | No |
| Configuration (same interface names and addresses) | `apply-config NEWFILE`: validates, regenerates the guard, stops the relay, installs both and reloads the guard atomically; then `systemctl start cerbix-relay` | No |
| Configuration that changes protected interface names or addresses | `systemctl stop cerbix-relay-interfaces` first (the relay stops with it), then `apply-config NEWFILE`, adapt the profiles, then `systemctl start cerbix-relay`; `apply-config` refuses otherwise | Yes |
| NetworkManager profiles | `systemctl stop cerbix-relay-interfaces`, `nmcli connection modify …` (or replace the file and `nmcli connection reload`), then `systemctl start cerbix-relay` | Yes |

An invalid new configuration, an invalid generated guard, a malformed DHCP
opt-in, a corrupted distribution or a new executable that rejects the current
configuration are refused before anything is replaced.

## Rollback

```sh
deploy/cerbix-relay-deploy list-backups
systemctl stop cerbix-relay
deploy/cerbix-relay-deploy rollback /var/backups/cerbix-relay/<timestamp>-<action>
deploy/cerbix-relay-deploy status
systemctl start cerbix-relay
```

- **Choosing the backup:**
  - an `install` backup holds the executable, scripts, units and administrative
    configuration from before that upgrade;
  - a `config` backup holds `config.json` and `guard.nft` from before that change.
- **Before restoring, `rollback`:**
  - verifies each backed-up file's checksum;
  - checks a backed-up guard with `nft -c`;
  - refuses while the relay is active, and refuses if the protected interfaces
    would change while they are active;
  - saves the current files as a new `pre-rollback` backup, so a rollback can
    itself be undone.
- **Restoring:** files are restored atomically with their recorded owner and
  mode, followed by `daemon-reload`. If the guard unit is active, the restored
  guard is reloaded in one transaction.
- **What it never does:** flush the ruleset, delete a table, touch
  NetworkManager or management networking, or remove configuration or backups.
- The backup made by a first installation is empty. To undo a first
  installation, uninstall instead.

## Uninstall

Preserves the configuration, backups, service identity and profiles by default:

```sh
systemctl disable --now cerbix-relay.service
systemctl stop cerbix-relay-interfaces.service       # deactivates the protected profiles
ip link show <client-if>; ip link show <device-if>   # both must fail (absent)
systemctl disable --now cerbix-relay-guard.service   # no ExecStop: the table stays
rm /etc/systemd/system/cerbix-relay.service /etc/systemd/system/cerbix-relay-guard.service \
   /etc/systemd/system/cerbix-relay-interfaces.service
rm -r /usr/local/libexec/cerbix-relay; rm /usr/local/bin/cerbix-relay
systemctl daemon-reload
nft delete table inet cerbix_relay                   # only now, with the VLANs down
```

Never flush the ruleset. Do not activate the protected profiles again without a
guard. Removing `/etc/cerbix-relay`, `/var/backups/cerbix-relay`, the sysusers
file, the user or the profiles is a separate, explicit decision.

## Migration from an existing deployment

See the [migration runbook](migration-from-poc.md). In short, the order is:

1. Read-only inventory and backups.
2. Install without activation.
3. Stop the old relays.
4. Deactivate the protected VLANs.
5. Retire the old guard, whose table-deleting `ExecStop` is harmless once the
   VLANs are down.
6. Adapt the existing profiles.
7. Load the new guard.
8. Start the relay.

There is a return path to the PoC. The new guard must be removed (with the
VLANs down) before the PoC runs again, because its output rules only let the
`cerbix-relay` user send on the protected interfaces.

## M5 target validation checklist

The maintainer reports M5.2/M5.3 complete on RC2. See [testing](testing.md#m5-owner-confirmed-raspberry-pi-validation)
for the exact evidence and its limits rather than treating every historical
checklist item as independently proven.

| Area | Target evidence / remaining boundary |
|---|---|
| LG | Discovery/control, standby wake, power-off, volume/pointer and same-VLAN operation confirmed; not all vendor/DIAL variants |
| Lifecycle | Reboot guard-before-VLAN ordering and SIGKILL restart confirmed; no proof of every shutdown/interleaving |
| Interface loss | Device VLAN removal exits 1 with persistent guard; manual recovery restored interfaces/ThinQ; no automatic host-network repair |
| Privileges | Non-root identity, capability sets, NoNewPrivs, seccomp, socket count and file modes observed; no formal certification |
| Regressions | Remote Tailscale, Jellyfin playback and Docker apps worked; not exhaustive routing-mode/service coverage |
| Resources | Limited continuous-operation CPU/RSS and drop-counter observations; not worst-case load guarantees |
| Rollback | Retain distribution/backups and the procedure above; a new target rollback rehearsal is not inferred from other tests |

After device interface loss, keep the guard loaded, correct the underlying
problem and use the existing units in an authorized recovery window:

```sh
systemctl restart cerbix-relay-interfaces.service
systemctl reset-failed cerbix-relay.service
systemctl start cerbix-relay.service
deploy/cerbix-relay-deploy status
```

Restarting the interface unit deactivates/reactivates the protected profiles;
verify management is separate before doing so. The daemon exits instead of
rebinding or editing profiles. Do not remove the guard to recover connectivity.

## Release distributions and upgrading from v0.1.0-rc.2

For the first stable distribution, commit the final documentation and build from
that approved clean commit with `CERBIX_ALLOW_DIRTY` unset. A tag is not required
before building. Verify artifacts and BUILDINFO, associate the release tag with
exactly the verified revision, then publish only with explicit maintainer
approval. Published releases can subsequently be reproduced from their clean
tagged checkout with the recorded toolchain.

Before installing, check BUILDINFO (version, exact commit, platform and
toolchain), the executable's VCS metadata (`go version -m`,
`vcs.modified=false`), SHA256SUMS and the archive checksum. Checksums detect
corruption; they are not signatures. The distribution ships the executable,
public synthetic templates and a deployment-documentation subset; validation
evidence, changelog, release notes and ADRs are in the
[complete v0.1.0 source repository](https://github.com/dcerbino-golib/cerbix-relay/tree/v0.1.0).
Use that repository when a documentation link targets a file absent from the
archive. Never add private configuration or reports to a distribution.

To upgrade an RC2 installation, use the existing [upgrade](#upgrade) and
[rollback](#rollback) procedures, preserving the current private configuration,
guard, profile settings and recorded install backup. v0.1.0 changes no port,
policy or guard generation relative to RC2; if `install` reports a different
guard identifier, stop and investigate before continuing.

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

## Verification status (M4.3)

Verified in a disposable Docker Desktop Linux ARM64 container (Debian trixie,
systemd 257, nftables 1.1.3, NetworkManager 1.52.1; privileged, `--network
none`, udev inactive; synthetic VLANs on veth parents, peer namespaces and
documentation addresses). Distributions were built on macOS with Go 1.27.4 by
`deploy/build-dist.sh`; two builds of the same commit were byte-identical.

- **Simulated migration** from a PoC-like deployment:
  - an old guard whose `ExecStop` deletes its table;
  - two manually activated profiles;
  - a root relay holding UDP 9 and 1900;
  - unrelated tables standing in for Docker/Tailscale.
  - Result: inventory, backups, installation without activation, cutover,
    functional SSDP and Wake through the relay, return to the PoC, and a second
    migration. The new guard blocked a root sender (`EPERM`) until it was
    removed with the VLANs down.
- **Installation and activation:** ownership and modes as documented;
  installation never enabled, started or loaded anything; activation was
  explicit.
- **Upgrade:**
  - v1→v2 executable;
  - a version with a different guard identifier (refused by readiness until
    `apply-config`);
  - configuration change while running;
  - DHCP opt-in kept across regeneration;
  - a profile change with the profiles down.
- **Failed upgrades** were all refused with nothing replaced:
  - corrupted distribution;
  - invalid configuration;
  - malformed opt-in;
  - interface rename while the interfaces were active.
- **Rollback:**
  - refused while the relay was running, for a tampered backup and for the
    first-installation backup;
  - otherwise restored the previous executable, units, configuration and guard
    (reloaded atomically), with consistent identifiers.
- **Uninstall:** the table was removed only after the VLANs were gone;
  configuration, backups, identity, profiles and unrelated tables were
  preserved. A reinstall left the existing configuration untouched.
- **Protection:** a monitor sampling every ~26 ms throughout recorded no
  moment with a protected VLAN up and no guard table.

Not verified by this historical M4.3 harness: real hardware, reboot, udev boot
or the real PoC. Later maintainer-reported target evidence is listed separately in
[testing](testing.md#m5-owner-confirmed-raspberry-pi-validation).
