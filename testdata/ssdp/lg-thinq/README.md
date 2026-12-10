# Synthetic LG ThinQ regression fixtures

Hand-authored synthetic SSDP datagrams reproduce protocol characteristics seen
in interoperability diagnostics: two-product WebOS SERVER, the legacy comma
UPnP declaration, empty EXT with OWS, mixed header casing, dynamic explicit
LOCATION ports, and an opaque vendor header. All addresses, UUIDs, client agent,
vendor device-name values and dates are synthetic. Files use literal CRLF.
These are not captured packets. Real capture evidence contained single-message
responses only; concatenation tests remain synthetic robustness tests.
