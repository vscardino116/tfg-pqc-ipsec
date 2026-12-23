#!/usr/bin/env python3
"""Replace this process with charon, using a private /var/run.

Started by testbed.py through `ip netns exec`, which already gives the process
its own mount namespace. charon always writes /var/run/charon.pid (the path is
fixed when it is compiled), so two daemons need two different /var/run.
"""
import os
import subprocess

CHARON = "/usr/libexec/ipsec/charon"

if __name__ == "__main__":
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/var/run"], check=True)
    os.execv(CHARON, [CHARON])
