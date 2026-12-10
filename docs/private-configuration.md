# Private configuration (M4.3)

The operational `config.json` is private: it holds real interface names,
addresses and MAC addresses. Keep it outside the repository (for example in an
administrator's private directory, then installed as `/etc/cerbix-relay/config.json`
by `cerbix-relay-deploy apply-config`). The repository ignores `/.private/`,
`/configs/private/`, `*.private.json` and `*.local.json`, but the safest place is
outside the checkout. Never paste it into issues, reports or logs.

Start from [`configs/example.json`](../configs/example.json) and the field
reference in [configuration](configuration.md). Every value below must come
from the target itself or from the device, never from guesses.

## Checklist

**Interfaces** (`interfaces.client`, `interfaces.device`)

- [ ] `name`: the exact kernel name of each protected VLAN interface
  (`ip -br link`), at most 15 characters, the same name as the NetworkManager
  profile's `connection.interface-name`.
- [ ] `address`, `prefix`, `broadcast`: the relay host's address on each VLAN,
  the canonical network prefix and its directed broadcast. They must equal what
  NetworkManager assigns (`ip -4 -br addr`); the readiness check compares them
  exactly.
- [ ] The address is stable: a static address in the profile, or a DHCP
  reservation that always gives the same address and prefix. With DHCP, opt in
  explicitly in `guard.nft` (see [deployment](deployment.md#dhcp-opt-in)).
- [ ] The management interface and its default route are **not** one of the two
  protected interfaces.

**Clients** (`client_sources`)

- [ ] Only the client networks or hosts that may search and wake, each inside the
  client prefix (`/32` for single hosts). Prefer the narrowest set.

**Devices** (`devices[]`)

- [ ] `id`: a neutral identifier (letters, digits, `_`, `-`).
- [ ] `address`: the device's stable address on the device VLAN (DHCP reservation
  or static), different from the relay's address.
- [ ] `wol.mac`: only a MAC address verified on the device itself or its DHCP
  lease, for a device that must be woken. Never add an unverified or guessed
  MAC; the relay never authorizes unknown MACs.
- [ ] `ssdp.profile`: `lg-thinq` for LG ThinQ devices, otherwise `strict`. The
  `lg-thinq` profile permits only the documented legacy SERVER declarations; all
  authorization and LOCATION checks still apply (see [SSDP validation](ssdp-validation.md)).
- [ ] `ssdp.st`: only the search targets clients actually use for this device
  (observed from the PoC or the client application), not `ssdp:all` unless a
  concrete target is also listed.
- [ ] `ssdp.nt` and `ssdp.nts`: the announcement types the device sends, and only
  the `nts` values needed (`ssdp:alive`, `ssdp:byebye`, `ssdp:update`).
- [ ] `ssdp.location`: `hosts` exactly the device address; `schemes` and `ports`
  only those seen in the device's real `LOCATION` headers.

**Protocols and ports**

- [ ] `ssdp.enabled` and `wol.enabled`: only what is needed.
- [ ] `ssdp.query_port`: a free UDP port ≥1024, not 1900, unused on the host
  (`ss -uln`).
- [ ] `wol.port`: 9 (the only accepted value). Port 9 and 1900 must be free on
  the protected addresses: stop any other relay (for example the PoC) first.
- [ ] `directions`: the four fixed directions, as in the example.

**Limits and logging**

- [ ] Keep the default `limits` unless a measurement on the target justifies a
  change ([configuration](configuration.md#limits-and-rates)); with both
  protocols enabled, `ssdp_queue` must exceed `min(wol_queue, devices)`.
- [ ] `logging.level`: `info` in operation; `debug` only temporarily.

## Validate before installing

```sh
cerbix-relay --check-config --config /path/to/private/config.json
cerbix-relay --print-nftables --config /path/to/private/config.json   # review the guard
```

Both run without privileges and change nothing. `cerbix-relay-deploy
apply-config` repeats both checks as the service user before installing.

## Not covered by M4

Representative LG framing (concatenated responses), DIAL and LG power-on/off
interoperability are M5 obligations. A configuration that validates is not
evidence that a device works through the relay.
