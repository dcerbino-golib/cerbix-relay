# Migration from an existing PoC deployment (M4.3 runbook)

This runbook replaces a hand-made deployment, consisting of:

- two manually activated NetworkManager VLAN profiles;
- a dedicated nftables guard whose unit deletes its table in `ExecStop`;
- Python SSDP and Wake-on-LAN relay processes;
- other services that must keep working (management access, Tailscale, Docker,
  media services).

The replacement is cerbix-relay with its guard and interface units. The runbook
uses placeholders only; keep the real values in a private file outside the
repository.

| Placeholder | Meaning |
|---|---|
| `<CLIENT_PROFILE>`, `<DEVICE_PROFILE>` | Existing NetworkManager VLAN profile names |
| `<CLIENT_IF>`, `<DEVICE_IF>` | Their kernel interface names |
| `<OLD_GUARD_UNIT>` | The existing guard's systemd unit |
| `<OLD_TABLE>` | Its nftables table, with family (for example `inet old_guard`) |
| `<POC_UNITS>` | The Python relay units (or how the processes are started) |
| `<BACKUP_DIR>` | A private root-only directory on the target, plus an off-host copy |
| `<DIST>` | The extracted, verified distribution directory |

Status: the ordering below was exercised in a disposable container with a
**simulated** PoC and old guard (see [deployment](deployment.md#verification-status-m43)).
The maintainer subsequently confirmed RC2 target deployment and M5 functionality
([testing](testing.md#m5-owner-confirmed-raspberry-pi-validation)); this does not
claim every migration/return branch was rehearsed on hardware. Further migrations
require an authorized window and a management/rollback path.

## Safety rules for every step

- A protected VLAN is **never** active without a guard table protecting it.
  Profiles go down before any incompatible firewall or profile change.
- Never `nft flush ruleset`, never restore a complete saved ruleset, never
  enable a distribution `nftables.service` that flushes; delete only a named
  table, and only when its VLANs are down.
- Old and new guards must not overlap on the protected interfaces while a relay
  runs. Each table's base chains are evaluated independently: an `accept` in
  one table does not override a `drop` in another, so the old guard can drop
  the new relay's traffic (for example its query port) and the new guard drops
  everything the PoC sends (its output rules allow only the `cerbix-relay`
  user).
- Do not touch the management interface, its default route, Tailscale, Docker
  or their firewall tables.
- Each step lists its verification; if a stop condition holds, stop and either
  fix it or follow [Return to the PoC](#5-return-to-the-poc).

## 1. Read-only inventory (no changes)

```sh
uname -m; systemctl --version | head -n 1; nft --version; nmcli --version; command -v setpriv
ip -br link; ip -4 -br addr; ip route show default; ip rule
nmcli -f NAME,UUID,TYPE,DEVICE,AUTOCONNECT connection show
nmcli connection show <CLIENT_PROFILE>    # and <DEVICE_PROFILE>
nft list tables; nft list ruleset > <BACKUP_DIR>/ruleset-before.txt   # reference only
systemctl cat <OLD_GUARD_UNIT>; systemctl status <OLD_GUARD_UNIT>
systemctl status <POC_UNITS>; ss -ulpn
cat /proc/sys/net/ipv4/ip_nonlocal_bind
systemctl list-units --type=service --state=running
```

Stop if:

- the architecture is not `aarch64`, or `nft`, `nmcli`, `setpriv` or a recent
  systemd is missing;
- `ip_nonlocal_bind` is not 0;
- the default route or the management address uses `<CLIENT_IF>` or `<DEVICE_IF>`;
- `<OLD_TABLE>` also filters interfaces other than the two VLANs (its removal
  would change other protections: a design decision is needed first);
- a process other than the PoC holds UDP 1900, 9 or the planned query port on
  the protected addresses;
- the profiles' interface names or addresses differ from the private
  configuration.

## 2. Backups (no changes)

Copy into `<BACKUP_DIR>` (root, mode 0700), verify with `sha256sum`, and keep an
off-host copy:

- `<OLD_GUARD_UNIT>` and its drop-ins (`systemctl cat` output and the files), the
  guard's rules file and `nft list table <OLD_TABLE>`;
- the two profiles: `/etc/NetworkManager/system-connections/<…>.nmconnection`;
- the PoC program files, units and configuration;
- the inventory outputs of step 1.

Stop if any copy fails or its checksum differs.

## 3. Install without activation (PoC keeps running)

```sh
cd <DIST> && sha256sum -c SHA256SUMS
<DIST>/deploy/cerbix-relay-deploy install
install -o root -g root -m 0644 <DIST>/deploy/networkmanager/interfaces.env /etc/cerbix-relay/interfaces.env
# edit it: CERBIX_RELAY_NM_PROFILES="<CLIENT_PROFILE> <DEVICE_PROFILE>"
<DIST>/deploy/cerbix-relay-deploy apply-config /path/to/private/config.json
<DIST>/deploy/cerbix-relay-deploy status
```

Verify:

- no cerbix-relay unit is enabled or active;
- the guard file is installed but **not loaded** (`nft list tables` is
  unchanged);
- the PoC still works;
- `guard.nft` is reviewed (interfaces, sources, devices, ports).

Do not load the new guard yet: its output rules would block the PoC.

## 4. Cutover (maintenance window)

1. **Stop the PoC.** Run `systemctl disable --now <POC_UNITS>`.
   - Verify: `ss -ulpn` shows nothing on 1900, 9 or the query port of the
     protected addresses.
2. **Deactivate the protected VLANs.** Run `nmcli connection down <CLIENT_PROFILE>`,
   then the same for `<DEVICE_PROFILE>`.
   - Verify: `ip link show <CLIENT_IF>` and `<DEVICE_IF>` fail (NetworkManager
     removes the VLAN devices).
   - Stop if either still exists.
3. **Retire the old guard.** The VLANs are down, so its `ExecStop` exposes
   nothing. Run `systemctl disable --now <OLD_GUARD_UNIT>`.
   - Verify: `nft list tables` no longer shows `<OLD_TABLE>`. If it is still
     there, delete only it: `nft delete table <OLD_TABLE>`.
   - Verify: every other table matches the inventory.
   - Optionally run `systemctl mask <OLD_GUARD_UNIT>` so it cannot start at boot.
4. **Adapt the existing profiles** (no duplicates).
   - Keep `<CLIENT_PROFILE>` and `<DEVICE_PROFILE>`.
   - Ensure `connection.autoconnect no`, the interface names and exact addresses
     of the private configuration, `ipv4.never-default yes` and
     `ipv6.method disabled`.
   - Use `nmcli connection modify …` only while the profiles are down.
   - With DHCP, keep a reservation and add the [DHCP opt-in](deployment.md#dhcp-opt-in).
5. **Load the new guard.** Run `systemctl enable cerbix-relay-guard.service`,
   then `systemctl restart cerbix-relay-guard.service`. Use `restart`: after an
   earlier return to the PoC the oneshot unit may still be "active" with no
   table, and `start` would then do nothing.
   - Verify: `/usr/local/libexec/cerbix-relay/cerbix-relay-ready --guard-only`
     exits 0.
   - Verify: `nft list table inet cerbix_relay` shows the reviewed rules, and the
     other tables are unchanged.
6. **Start the relay.** Run `systemctl enable cerbix-relay.service`, then
   `systemctl start cerbix-relay.service`. This activates the profiles through
   `cerbix-relay-interfaces.service`, checks readiness, then starts the relay.
   - Verify: `cerbix-relay-deploy status` reports all units active, ready `yes`
     and matching identifiers.
   - Verify: `journalctl -u cerbix-relay` shows "cerbix-relay starting" and no
     error.
7. **Regression checks.**
   - Default route and management SSH are unchanged.
   - Tailscale status and remote access, Docker containers and media services
     work.
   - Compared with the inventory, the ruleset has only lost `<OLD_TABLE>` and
     gained `inet cerbix_relay`.
8. **Functional checks (M5).** LG ThinQ discovery, control, power-off and
   wake-up.
   - If they fail and cannot be fixed within the window, return to the PoC.

## 5. Return to the PoC

1. **Stop the relay and deactivate the profiles.** Run
   `systemctl stop cerbix-relay-interfaces.service`.
   - The relay stops through `BindsTo=`, and the profiles are deactivated.
   - Verify: `<CLIENT_IF>` and `<DEVICE_IF>` are absent.
2. **Disable and stop the units.** Run
   `systemctl disable --now cerbix-relay.service cerbix-relay-guard.service`.
   - The guard unit has no `ExecStop`, so its table stays until step 3.
   - Stopping the unit keeps it from being reported "active" without a table
     later.
3. **Remove the new guard, with the VLANs still down.** Run
   `nft delete table inet cerbix_relay`.
   - This is required: its output chain lets only the `cerbix-relay` user send
     on the protected interfaces, and its input chain accepts only the Go
     relay's endpoints. The PoC would be blocked.
4. **Restore the old guard.** Run `systemctl unmask <OLD_GUARD_UNIT>` if it was
   masked, then `systemctl enable --now <OLD_GUARD_UNIT>`.
   - Verify that `<OLD_TABLE>` is loaded.
   - Recommended, as an owner decision: first add a drop-in with an empty
     `ExecStop=`, so that stopping the old unit no longer removes its protection.
5. **Re-adapt the profiles** only if step 4.4 changed something the PoC needs
   (restore them from `<BACKUP_DIR>`, with the profiles still down).
6. **Activate and start.** Activate the profiles as before (`nmcli connection up
   …`), then `systemctl enable --now <POC_UNITS>`.
   - Verify the ports, the PoC function and the regression checks of step 4.7.

The cerbix-relay files and the private configuration stay installed (disabled)
for a later attempt.
