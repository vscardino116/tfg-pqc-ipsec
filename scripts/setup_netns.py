#!/usr/bin/env python3
"""Create the server and client network namespaces of the testbed (run as root)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

NAMESPACES = {"server": "10.0.0.1", "client": "10.0.0.2"}

# Address of each side inside the tunnel. It must differ from the IKE address:
# kernel-libipsec refuses a CHILD_SA whose traffic selector is the peer itself.
INNER_IPS = {"server": "10.1.0.1", "client": "10.2.0.1"}

STRONGSWAN_CONF = """\
charon {{
    pid_file = /var/run/{ns}/charon.pid
    load_modular = yes
    plugins {{
        include strongswan.d/charon/*.conf
        vici {{
            socket = unix:///tmp/{ns}.vici
        }}
    }}
    include strongswan.d/testbed/*.conf
}}
swanctl {{
    socket = unix:///tmp/{ns}.vici
}}
"""


def sh(command):
    """Run a command and stop the script if it fails."""
    subprocess.run(command.split(), check=True)


def sh_optional(command):
    """Run a cleanup command that may fail if there is nothing to clean."""
    subprocess.run(command.split(), stderr=subprocess.DEVNULL, check=False)


def remove(path):
    """Equivalent to `rm -rf`."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def clean_up():
    sh_optional("pkill -9 -x charon")
    for ns in NAMESPACES:
        sh_optional(f"ip netns del {ns}")
    for path in Path("/var/run").glob("charon.*"):
        remove(path)
    for ns in NAMESPACES:
        remove(Path("/var/run", ns))
        remove(Path("/etc/netns", ns))


def create_network():
    sh("ip link add veth-server type veth peer name veth-client")
    for ns in NAMESPACES:
        sh(f"ip link set veth-{ns} netns {ns}")
    for ns, ip in NAMESPACES.items():
        sh(f"ip netns exec {ns} ip link set lo up")
        sh(f"ip netns exec {ns} ip link set veth-{ns} up")
        sh(f"ip netns exec {ns} ip addr add {ip}/24 dev veth-{ns}")
        sh(f"ip netns exec {ns} ip addr add {INNER_IPS[ns]}/24 dev lo")


def prepare_directories(ns):
    etc_dir = Path("/etc/netns", ns)
    for subdir in ("x509", "x509ca", "private"):
        (etc_dir / "swanctl" / subdir).mkdir(parents=True, exist_ok=True)
    shutil.copytree("/etc/strongswan.d", etc_dir / "strongswan.d", symlinks=True)
    Path("/var/run", ns).mkdir(parents=True, exist_ok=True)
    (etc_dir / "strongswan.conf").write_text(STRONGSWAN_CONF.format(ns=ns))


def main():
    if os.geteuid() != 0:
        sys.exit("Error: run this script as root (sudo ./scripts/setup_netns.py)")

    print("1. Cleaning up previous namespaces and processes...", flush=True)
    clean_up()

    print("2. Creating isolated network namespaces (server & client)...", flush=True)
    for ns in NAMESPACES:
        sh(f"ip netns add {ns}")

    print("3. Creating virtual Ethernet pair (veth) and assigning IPs...", flush=True)
    create_network()

    print("4. Preparing isolated /etc/netns and /var/run directories...", flush=True)
    for ns in NAMESPACES:
        prepare_directories(ns)

    print("Network namespaces ready: server (10.0.0.1) <---> client (10.0.0.2)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Error: command failed ({error.returncode}): {' '.join(error.cmd)}")
    except FileNotFoundError as error:
        sys.exit(f"Error: not found: {error.filename}")
