# Wake-on-LAN payload validation

`internal/wol` is a pure codec, not a sender or authorization policy. It has no
sockets, timers, scheduler, goroutines or host inspection. See
[configuration](configuration.md) and [ADR-0004](adr/ADR-0004-wol-thinq.md).

## Exact supported formats

| Format | Payload layout | Bytes |
|---|---|---:|
| Standard | Six FF bytes, then sixteen identical copies of a six-byte MAC | 102 |
| ThinQ | Complete Standard payload, six 00 bytes, then ASCII THINQ | 113 |

No prefix offsets, extra bytes, SecureOn password, concatenated payloads or other
suffixes are accepted. ThinQ identifies this supported payload variant only;
it is not evidence that a specific device/application/network will interoperate.
No real MAC or private packet capture is needed to exercise the codec.

## Types and APIs

```go
type MAC [6]byte
func Parse(data []byte) (Packet, error)
func BuildStandard(mac MAC) ([102]byte, error)
```

MAC is comparable. Packet contains MAC and Format; Standard/ThinQ are explicit
nonzero Format values. Parse requires exactly 102 or 113 bytes, checks all six FF
bytes, a nonzero unicast destination, all sixteen MAC repetitions and, for ThinQ,
every suffix byte. Zero MAC, multicast and broadcast fail. A locally administered
unicast MAC is valid structurally; it is not automatically authorized.

Parse does not modify input and returns a value independent of its buffer.
BuildStandard returns an owned fixed array, with no shared buffer; invalid MAC
returns a zero array. Convert ThinQ by Parse followed by BuildStandard(packet.MAC),
not by forwarding an arbitrary prefix. The regenerated standard packet omits
the ThinQ suffix. Config reuses BuildStandard for MAC validity.

## Deterministic errors and privacy

Parse precedence: length, FF prefix, destination MAC, repeated MAC bytes, ThinQ
suffix. Any error returns a zero Packet. Fixed sentinels are ErrInvalidLength,
ErrInvalidPrefix, ErrInvalidMAC, ErrInconsistentMAC and ErrInvalidThinQSuffix;
no input bytes or operational identifiers appear in their messages.

## Authorization and future integration

A parsed MAC identifies the requested destination; validity does not prove its
owner or authorize transmission. Future runtime policy must additionally check
source subnet, interface, destination broadcast/port and device MAC allowlist.
No unknown MAC may be learned or authorized automatically.
The planned per-device cooldown starts at the last actual send. Scheduling,
reservation, bounded queues, cancellation, retransmission timing and UDP output
remain unimplemented. Config stores approved initial timing values only; codec
acceptance is independent of those settings and of SSDP limits.

Unit/mutation/ownership tests, independent packet oracles, fuzz targets and
allocation benchmarks are available. Go 1.27.4 macOS ARM64 testing and Linux ARM64
cross-compilation are recorded; no Linux execution, new hardware/network test,
Go 1.26 validation or real ThinQ compatibility is asserted. See [testing](testing.md).
