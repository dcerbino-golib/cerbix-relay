#!/bin/sh
# Runs the relay Linux end-to-end test inside a DISPOSABLE network namespace
# (for example: docker run --rm --network none --cap-add NET_ADMIN --cap-add
# NET_RAW ...). It creates synthetic veth pairs with documentation addresses
# only. Never run it on a host or production namespace.
# Usage: netns.sh /path/to/relay.test
set -eu
test_bin=$1
# Portable across iproute2 and BusyBox ip (which names the peer veth0).
mkpair() {
	ip link add name "$1" type veth peer name "$2"
	[ -e "/sys/class/net/$2" ] || ip link set veth0 name "$2"
}
mkpair client0 client0p
mkpair device0 device0p
ip addr add 192.0.2.2/24 broadcast 192.0.2.255 dev client0
ip addr add 198.51.100.2/24 broadcast 198.51.100.255 dev device0
for i in client0 client0p device0 device0p; do ip link set "$i" up; done
# Static neighbor for the synthetic client host that receives the Response.
arp -i client0 -s 192.0.2.50 "$(cat /sys/class/net/client0p/address)"
sleep 1
CERBIX_RELAY_NETTEST=1 "$test_bin" -test.v -test.count=1 -test.run 'TestLinuxRelay'
