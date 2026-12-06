#!/bin/sh
# Runs the executable-level integration tests (M3.4) inside a DISPOSABLE
# network namespace, for example:
#   docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
#     [--sysctl net.ipv4.ip_unprivileged_port_start=1024] ...
# It creates synthetic veth pairs with documentation addresses only and never
# changes host configuration. Never run it on a host or production namespace.
# Usage: exec-netns.sh /path/to/cmd.test /path/to/cerbix-relay 'TestRegexp' [extra env...]
set -eu
test_bin=$1 relay_bin=$2 pattern=$3
shift 3
mkpair() {
	ip link add name "$1" type veth peer name "$2"
	[ -e "/sys/class/net/$2" ] || ip link set veth0 name "$2"
}
mkpair client0 client0p
mkpair device0 device0p
ip addr add 192.0.2.2/24 broadcast 192.0.2.255 dev client0
ip addr add 198.51.100.2/24 broadcast 198.51.100.255 dev device0
for i in client0 client0p device0 device0p; do ip link set "$i" up; done
# Static neighbors for the synthetic client hosts that receive Responses.
mac=$(cat /sys/class/net/client0p/address)
i=10
while [ "$i" -le 60 ]; do
	arp -i client0 -s "192.0.2.$i" "$mac"
	i=$((i + 1))
done
sleep 1
env CERBIX_RELAY_EXECTEST=1 CERBIX_RELAY_BIN="$relay_bin" "$@" \
	"$test_bin" -test.v -test.count=1 -test.run "$pattern"
