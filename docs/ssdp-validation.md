# SSDP syntax and semantic validation

This documents the implemented **Cerbix IPv4/UDP subset**, not a universal
UPnP/HTTP parser or a conforming implementation of every UDA revision. Profile
names do not attest interoperability. See [configuration](configuration.md),
[functional requirements](functional-spec.md) and [ADR-0003](adr/ADR-0003-ssdp-correlation.md).

## API and ownership

```go
ParseDatagram(data []byte, limits Limits) ([]Message, error)
ValidateMessage(Message, Profile, Limits) (SemanticMessage, error)
ParseLocation(string) (Location, error)
MatchLocation(Location, LocationRule) error
```

ParseDatagram returns owned strings and ordered Headers; changing the input
buffer cannot change them. Message and Headers remain caller-mutable.
Message.Values(name) performs ASCII case-insensitive lookup and returns a fresh
slice of raw values; nil means absent, while a present empty value is distinct.
ValidateMessage rechecks direct/programmatically altered Messages with bounded
syntax and resource guards. The caller must not mutate input concurrently.
SemanticMessage has private fields, owned strings and an independent snapshot;
Snapshot and OpaqueMetadata return independent collections. Typed accessors
have explicit presence indicators, including numeric zero and empty EXT.
No API opens sockets, fetches URLs, resolves DNS, reads clocks or authorizes traffic.

## Datagram framing and limits

Only these exact start-lines are supported:

```text
M-SEARCH * HTTP/1.1
NOTIFY * HTTP/1.1
HTTP/1.1 200 OK
```

Each line ends in CRLF and each message ends in CRLF CRLF. No body, folding,
leading-whitespace header continuation, whitespace before the colon, isolated
CR/LF, NUL, DEL or other ASCII controls except HTAB are allowed. Header names
follow ASCII token: letters/digits and the following punctuation:

```text
! # $ % & ' * + - . ^ _ ` | ~
```

Names are stored lowercase; all bytes after the colon are preserved as values, including
outer SP/HTAB and opaque bytes 0x80..0xff. UTF-8 is not required for opaque values.
Unknown repeated headers retain wire order; they are not silently merged.

Content-Length may be absent or exactly one ASCII 0 surrounded only by optional
SP/HTAB; 00, +0, lists and any nonzero value fail. Transfer-Encoding is always
rejected by the parser. TCPPORT.UPNP.ORG is additionally prohibited by semantics.

A datagram contains one Search/Notify or 1..Limits.Messages complete HTTP 200
responses concatenated directly at framing boundaries. Mixed kinds, incomplete
last messages, body bytes or other trailing data reject the entire datagram:
error returns nil, never partial results. The parser does not search for HTTP
substrings within header values. Concatenation fixtures are synthetic and real
LG framing remains an open compatibility gate.

| Limit | Minimum | Default / maximum | Counting |
|---|---:|---:|---|
| DatagramBytes | 1 | 8192 | Entire datagram including all delimiters |
| Messages | 1 | 8 | Complete messages/datagram |
| Headers | 1 | 64 | Per message, including unknown fields |
| LineBytes | 1 | 1024 | Each line including CRLF, start-line and final empty line |

Limits must be explicit, valid and LineBytes≤DatagramBytes; zero is never a
default/unlimited setting. DefaultLimits returns the ceiling values. Low positive
limits may admit no useful message. Limits and datagram size are checked before
input-proportional parsing/copies. Aggregate concatenation bytes are a parser/
caller responsibility; ValidateMessage validates one Message, not a datagram batch.

## Contextual header matrix

The first 21 field rows (HOST through CPUUID) are project singleton headers:
required means exactly one,
otherwise at most one, regardless of casing or opaque status. This set is not a
universal HTTP singleton rule. Unknown fields may repeat within the header budget.

R=required; O=optional/pertinent; U=unused, **not forbidden**; X=rejected.
V=strict semantic grammar when present; I=opaque, checked only for syntax/size/
singleton rules. Optional versus unused describes the field's role, not permission
to forward. A trailing + means required for modern 1.1/2.0 contexts, otherwise
optional; 2 means required for an explicit 2.0 Search declaration. Other legacy
presence is allowed subject to its V/I treatment, not automatically forbidden.

| Header | Search | Response | alive | byebye | update |
|---|---|---|---|---|---|
| HOST | R:V | U:I | R:V | R:V | R:V |
| MAN | R:V | U:I | U:I | U:I | U:I |
| MX | R:V | U:I | U:I | U:I | U:I |
| ST | R:V | R:V | U:I | U:I | U:I |
| NT | U:I | U:I | R:V | R:V | R:V |
| NTS | U:I | U:I | R:V | R:V | R:V |
| USN | U:I | R:V | R:V | R:V | R:V |
| LOCATION | U:V | R:V | R:V | U:V | R:V |
| CACHE-CONTROL | U:I | R:V | R:V | U:I | U:I |
| SERVER | U:I | R:V | R:V | O:V | O:V |
| EXT | U:I | R:V | U:I | U:I | U:I |
| DATE | U:I | O:I | U:I | U:I | U:I |
| CONTENT-LENGTH | O:V | O:V | O:V | O:V | O:V |
| USER-AGENT | O:V | U:I | U:I | U:I | U:I |
| BOOTID.UPNP.ORG | U:I | R+:V | R+:V | R+:V | R:V |
| CONFIGID.UPNP.ORG | U:I | O:V | R+:V | R+:V | R:V |
| NEXTBOOTID.UPNP.ORG | X | X | X | X | R:V |
| SEARCHPORT.UPNP.ORG | U:I | O:V | O:V | U:I | O:V |
| SECURELOCATION.UPNP.ORG | U:V | O:V | O:V | U:V | O:V |
| CPFN.UPNP.ORG | R2:V | U:I | U:I | U:I | U:I |
| CPUUID.UPNP.ORG | O:I | U:I | U:I | U:I | U:I |
| TRANSFER-ENCODING | X | X | X | X | X |
| TCPPORT.UPNP.ORG | X | X | X | X | X |
| Application-URL and other unknown extensions | U:I | U:I | U:I | U:I | U:I |

Byebye without SERVER is LegacyUnspecified when neither boot nor config is
present. Either modern identifier makes it ModernUnspecified and requires both.
Update always requires boot, config and next, with or without SERVER. Response
and alive require a valid SERVER, so cannot be unspecified. Update declaring 1.0
is rejected. Legacy optional boot/config fields are V where the matrix consumes
them. SECURELOCATION is checked wherever present, even in otherwise unused
contexts; its presence does not impose a new Device Protection feature here.

The matrix is a local accepted operational contract informed by UDA 1.0/1.1/2.0
and HTTP. It deliberately does not enforce every optional UDA extension. Its R/U/X
labels should not be quoted as universal normative requirements.

## Consumed fields and revision declarations

Only outer ASCII SP/HTAB is trimmed for V fields. No TrimSpace, Unicode folding,
implicit target alias or URL path normalization is performed. Empty V values fail
except EXT; I values may be empty or non-UTF-8 within syntactic bounds.

| Field | Implemented grammar and restrictions |
|---|---|
| HOST | Exactly 239.255.255.250:1900 after OWS |
| MAN | Exactly the quoted string "ssdp:discover" |
| MX | One digit 1..5 seconds; not 01; configured mx_max_seconds is a separate future runtime check |
| NTS | Exact ssdp:alive, ssdp:byebye or ssdp:update |
| CACHE-CONTROL | A single ASCII case-insensitive max-age name, OWS around name/value and =, decimal digits 0..2147483647; no list/quoted value; leading zeros allowed;0 is expired |
| EXT | Empty after OWS |
| BOOTID/CONFIGID/NEXTBOOTID | Decimal digits 0..2147483647, leading zeros allowed, no signs; update NEXTBOOTID>BOOTID, no wraparound interpretation |
| SEARCHPORT | Decimal digits 49152..65535, leading zeros allowed; does not change configured query_port or select egress |

The CONFIGID receive domain is 31 bits as approved. Its 24-bit freely assignable
range and upper reserved values do not narrow this structural parser to 24 bits;
acceptance does not certify lawful assignment, authenticity or authorization.
The project does not generate runtime IDs here.

SERVER requires three initial token/token products separated by SP/HTAB: an OS
product, exact UPnP/1.0 or UPnP/1.1 or UPnP/2.0, then a product/version. Further
HTTP products/comments are permitted. These are untrusted declarations, not
vendor/OS/device authentication.

The configured `lg-thinq` profile additionally accepts exactly these complete
SERVER values (after outer SP/HTAB trimming), in Response and NOTIFY contexts:

- `WebOS/4.0.0 UPnP/1.0`
- `WebOS/4.1.0 UPnP/1.0`
- `Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9`

These declarations were reproduced from private interoperability evidence;
public regression datagrams are independently constructed with synthetic
identifiers. The first two omit the third product; the third has a legacy comma
version. They are interpreted as untrusted UPnP 1.0 declarations and preserved
byte-for-byte as header values on egress. This finite exception does not apply
to USER-AGENT, arbitrary versions, added products, malformed framing, or the
`strict` profile. All required headers, USN relations, selectors, same-device
LOCATION rules, correlation, budgets and transport isolation still apply.
No real-device success is implied by the local reproduction.

Search USER-AGENT accepts bounded general HTTP syntax: product followed by zero
or more SP/HTAB-separated products/comments; product=token optionally /token.
Comments must follow an initial product, balance parentheses with depth≤4 and
allow HTTP quoted-pair and opaque obs-text. A UPnP claim is recognized only as a
top-level product, never a comment substring. Any case-insensitive UPnP product
is a candidate but must have exact spelling UPnP, supported version, second
element position and the same three-product prefix as SERVER. Duplicate,
malformed, unsupported or misplaced explicit claims fail; they never downgrade
to legacy. An otherwise valid UA without a claim, or no UA, yields Unspecified.
CPFN/CPUUID presence never infers a revision; UA elsewhere is opaque.

CPFN is required for a Search declaring 2.0; otherwise optional and V in Search.
After outer OWS it is 1..256 bytes of valid UTF-8. Reject Unicode Cc/Cf/Cs/Zl/Zp,
Zs except ASCII space, U+FDD0..U+FDEF and code points ending FFFE/FFFF; no internal
HTAB, replacement or Unicode normalization. Letters, combining sequences and
permitted emoji are data, not identity or safe raw log text.
DATE and CPUUID stay opaque even when malformed or empty; no clock/date parsing,
UUID inference or typed validity is asserted for them. This preserves metadata,
not universal compliance with every possible sender's metadata format.

## Targets and USN

ST/NT lexemes are at most 256 bytes. Exact lowercase prefixes are required:
ssdp:all (Search only), upnp:rootdevice, uuid:UUID36, or
urn:NID:(device|service):name:version. UUID36 has 8-4-4-4-12 hex digits with hyphens;
hex case is structurally accepted, no variant/version/identity authenticity is
imposed. Local URN rules: NID 1..32 ASCII alphanumeric at both ends, internal
alphanumeric/hyphen, excluding urn case-insensitively; name=[A-Za-z_][A-Za-z0-9_.-]{0,63};
canonical version 1..2147483647 without leading zeros. Dots in NID are rejected,
not translated to hyphens. Kind, namespace, name and lexeme case are not aliased.
These are deliberate legacy-aware local restrictions, not a universal URI grammar.

USN is≤512 bytes: uuid:UUID36 optionally followed by :: and a root/device/service
target (never all or a UUID suffix). For UUID ST/NT, USN must be the same binary
UUID without suffix. For rootdevice it needs the rootdevice suffix. For type
NOTIFY, suffix kind/namespace/name/version equal NT; for Response the suffix
version may equal or exceed ST, with kind/namespace/name equal exactly. Higher
USN version does not authorize a higher ST or create an allowlist equivalence.
Target type version and UPnP protocol revision are separate numbers. Neither
UUID nor USN is proof of identity. Correlation is enforced separately by
`internal/service`, not by this semantic validator.

## LOCATION subset and endpoint matching

ParseLocation validates a bounded absolute HTTP/HTTPS URL; scheme comparison is
ASCII-insensitive, while Original preserves the exact post-OWS URL. Raw input
ceiling is 1024 bytes; enclosing header line limits can be stricter. Required:
canonical dotted IPv4 literal host, usable unicast as in the validator; no DNS,
IPv6, mapped IPv6, alternate numeric notation, leading-zero octets, userinfo,
fragment marker (even empty), backslash, controls, spaces, non-ASCII raw bytes or
percent escapes in authority. Ports are canonical decimal 1..65535, no leading
zeros/signs/empty explicit port. Implicit effective ports are 80/443.

Path may be empty or start with /; query may be absent or explicitly empty.
Double slash is permitted in the path; raw . and .. path segments are rejected.
Allowed raw path/query characters: ASCII alphanumeric, - _ ~ . / and
! $ & ' ( ) * + , ; = : @; query additionally allows ?. Percent escapes are
allowed only when decoding to ASCII alphanumeric or - _ ~; escapes to dot, slash,
percent, separators, controls or non-ASCII are rejected. No path cleaning,
percent decoding into a rewritten URL or implicit / is performed.
SECURELOCATION additionally requires HTTPS. Both recognized URLs are
structurally validated whenever present, including optional/unused contexts.

MatchLocation separately requires a valid explicit rule with one host,1..2 unique
lowercase schemes and 1..16 unique ports; host must match exactly and the effective
port/scheme must each be permitted. It returns an error for missing/invalid rules
or a zero Location. This is endpoint matching, not complete traffic authorization.
No URL is fetched or reachability checked.

## Errors, metadata and egress boundary

Parser errors are fixed sentinels. SemanticError contains only a closed code and
field enum. Error precedence: profile/limits; direct shape/global prohibitions in
header order; NTS; contextual NEXTBOOTID; revision declaration; required fields in
fixed order; V grammars; USN and numeric relations. Rejected semantics returns a
zero SemanticMessage. NEXTBOOTID outside update cannot be legalized by missing
or invalid NTS. No raw payload, URL or untrusted header text appears in errors.

OpaqueMetadata distinguishes informational known fields from unknown extensions,
retaining their order and original value bytes. Syntactic preservation does not
permit policy consumption, raw logging or forwarding. In particular Application-URL
can point elsewhere and does not inherit LOCATION matching. Egress treatment of
extensions, consistent snapshot use and conjunctive device/source/pending/endpoint
checks are implemented by `internal/policy` and `internal/service`. Validating
one representation then forwarding a modified original is unsafe. Serialization
and Linux transport are separate from this parser/semantic package.
