#!/usr/bin/env python3
"""Bring the IPsec tunnel up or down with a given authentication algorithm.

    sudo ./scripts/tunnel.py up mldsa65
    sudo ./scripts/tunnel.py down
"""
import argparse

import testbed
from setup_netns import INNER_IPS


def up(algorithm):
    testbed.ensure_network()

    print(f"[*] Starting strongSwan with the {algorithm} certificates...", flush=True)
    testbed.start(algorithm)

    print("[*] Establishing the tunnel from the client...", flush=True)
    output = testbed.initiate()
    for line in output.splitlines():
        if "authentication of" in line or "established" in line:
            print(f"    {line}")

    print("[*] Sending 3 pings through the tunnel...", flush=True)
    testbed.in_netns(
        "client", "ping", "-c", "3", "-W", "2", "-I", INNER_IPS["client"], INNER_IPS["server"]
    )
    print(testbed.in_netns("client", "swanctl", "--list-sas"))
    print(f"Tunnel up with {algorithm}. Logs in {testbed.LOG_DIR}")


def main():
    parser = argparse.ArgumentParser(description="Bring the IPsec tunnel up or down.")
    commands = parser.add_subparsers(dest="command", required=True)
    up_parser = commands.add_parser("up", help="start strongSwan and establish the tunnel")
    up_parser.add_argument("algorithm", choices=testbed.PKI_DIRS)
    commands.add_parser("down", help="stop strongSwan")
    args = parser.parse_args()
    testbed.require_root()

    if args.command == "up":
        up(args.algorithm)
    else:
        testbed.stop()
        print("Tunnel down.")


if __name__ == "__main__":
    testbed.run(main)
