#!/bin/sh
# Runs the transport Linux tests inside a DISPOSABLE network namespace (for
# example: docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW ...). It creates
# synthetic veth pairs with documentation addresses only. Never run it on a
# host or production namespace: it creates, removes, readdresses and takes
# down synthetic interfaces.
# Usage: netns.sh /path/to/transport.test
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
peer_mac=$(cat /sys/class/net/client0p/address)
arp -i client0 -s 192.0.2.50 "$peer_mac"
sleep 1
export CERBIX_TRANSPORT_NETTEST=1
"$test_bin" -test.v -test.count=1
su -s /bin/sh nobody -c "CERBIX_TRANSPORT_NETTEST=1 $test_bin -test.v -test.count=1 -test.run TestLinuxNamespaceUnprivileged"
# Mutating steps, each alone and in this order: topology changes (F2), then
# the link-down attempted failure (the test takes device0 down itself).
CERBIX_TRANSPORT_TOPOLOGY=1 "$test_bin" -test.v -test.count=1 -test.run 'TestLinuxNamespaceTopologyChange'
CERBIX_TRANSPORT_LINKDOWN=1 "$test_bin" -test.v -test.count=1 -test.run 'TestLinuxNamespaceZAttemptedFailure'
