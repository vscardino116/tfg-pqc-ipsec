#!/bin/bash
set -e

echo "1. Cleaning up previous namespaces and processes..."
pkill -9 -f charon 2>/dev/null || true
ip netns del server 2>/dev/null || true
ip netns del client 2>/dev/null || true
rm -rf /var/run/charon.* /var/run/server /var/run/client /etc/netns/server /etc/netns/client

echo "2. Creating isolated network namespaces (server & client)..."
ip netns add server
ip netns add client

echo "3. Creating virtual Ethernet pair (veth) and assigning IPs..."
ip link add veth-server type veth peer name veth-client
ip link set veth-server netns server
ip link set veth-client netns client

ip netns exec server ip link set lo up
ip netns exec server ip link set veth-server up
ip netns exec server ip addr add 10.0.0.1/24 dev veth-server

ip netns exec client ip link set lo up
ip netns exec client ip link set veth-client up
ip netns exec client ip addr add 10.0.0.2/24 dev veth-client

echo "4. Preparing isolated /etc/netns and /var/run directories..."
for NS in server client; do
    mkdir -p /etc/netns/$NS/{swanctl/x509,swanctl/x509ca,swanctl/private}
    cp -r /etc/strongswan.d /etc/netns/$NS/strongswan.d
    mkdir -p /var/run/$NS

    cat << INNER_EOF > /etc/netns/$NS/strongswan.conf
charon {
    pid_file = /var/run/$NS/charon.pid
    load_modular = yes
    plugins {
        include strongswan.d/charon/*.conf
        vici {
            socket = unix:///tmp/$NS.vici
        }
    }
}
swanctl {
    socket = unix:///tmp/$NS.vici
}
INNER_EOF
done

echo "Network namespaces ready: server (10.0.0.1) <---> client (10.0.0.2)"
