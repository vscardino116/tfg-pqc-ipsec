"""Shared helpers to run strongSwan in the server and client namespaces."""
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import setup_netns

REPO = Path(__file__).resolve().parent.parent
LOG_DIR = REPO / "results" / "logs"
SIDES = tuple(setup_netns.NAMESPACES)
CONNECTION = "tfg-tunnel"
CHILD = "net-net"

# Directory with the PKI of each authentication algorithm.
PKI_DIRS = {
    "ecdsa": REPO / "certs/classic",
    "mldsa44": REPO / "certs/pqc/mldsa44",
    "mldsa65": REPO / "certs/pqc/mldsa65",
    "mldsa87": REPO / "certs/pqc/mldsa87",
}

# max_packet: charon drops messages over 10000 bytes by default, and an IKE_AUTH
# with ML-DSA-87 takes about 13000. The value is the same for every algorithm.
#
# The timestamps are seconds since the epoch with microseconds, the same clock
# that the kernel uses for captured packets.
CHARON_CONF = """\
max_packet = 20000
cert_cache = {cert_cache}
filelog {{
    testbed {{
        path = {log_path}
        time_format = %s
        time_precision = us
        flush_line = yes
        append = no
        default = {log_level}
    }}
}}
"""


class TestbedError(Exception):
    """A step of the testbed failed; the message says which one."""


def require_root():
    if os.geteuid() != 0:
        sys.exit(f"Error: run this script as root (sudo {sys.argv[0]} ...)")


def give_to_user(path):
    """Give a file created with sudo back to the user who ran sudo."""
    if "SUDO_UID" in os.environ:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def make_dir(path):
    """Create a directory inside the repository, owned by the user."""
    missing = [p for p in (path, *path.parents) if not p.exists()]
    path.mkdir(parents=True, exist_ok=True)
    for created in missing:
        give_to_user(created)


def in_netns(side, *command, timeout=60):
    """Run a command in a namespace and return its output; fail if it fails."""
    result = subprocess.run(
        ["ip", "netns", "exec", side, *command],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout,
    )
    if result.returncode != 0:
        raise TestbedError(
            f"`{' '.join(command)}` failed in {side}:\n{result.stdout.strip()}"
        )
    return result.stdout


def log_path(side, algorithm):
    return LOG_DIR / f"{side}_{algorithm}.log"


def ensure_network():
    """Create the namespaces unless they are already up with this layout."""
    for side, inner_ip in setup_netns.INNER_IPS.items():
        conf = Path("/etc/netns", side, "strongswan.conf")
        if (not Path("/var/run/netns", side).exists()
                or not conf.exists() or "testbed" not in conf.read_text()
                or inner_ip not in in_netns(side, "ip", "addr", "show", "lo")):
            setup_netns.main()
            return


def deploy(algorithm, log_level, cert_cache):
    """Install the certificates and the configuration of `algorithm`."""
    pki = PKI_DIRS[algorithm]
    make_dir(LOG_DIR)
    for side in SIDES:
        etc_dir = Path("/etc/netns", side)
        files = {
            pki / "ca-cert.pem": "x509ca",
            pki / f"{side}-cert.pem": "x509",
            pki / f"{side}-key.pem": "private",
        }
        for source, subdir in files.items():
            if not source.exists():
                raise TestbedError(
                    f"{source} does not exist; generate the certificates first "
                    "with gen_classic_pki.py and gen_pqc_pki.py (without sudo)"
                )
            target_dir = etc_dir / "swanctl" / subdir
            shutil.rmtree(target_dir, ignore_errors=True)
            target_dir.mkdir(parents=True)
            shutil.copy(source, target_dir)
        (etc_dir / "swanctl/private" / f"{side}-key.pem").chmod(0o600)
        shutil.copy(REPO / "configs" / f"{side}.conf", etc_dir / "swanctl/swanctl.conf")

        log = log_path(side, algorithm)
        log.write_text("")
        give_to_user(log)
        conf_dir = etc_dir / "strongswan.d/testbed"
        conf_dir.mkdir(exist_ok=True)
        (conf_dir / "charon.conf").write_text(CHARON_CONF.format(
            log_path=log, log_level=log_level,
            cert_cache="yes" if cert_cache else "no",
        ))


def charon_pids(side):
    """Return the charon processes that run inside a namespace."""
    result = subprocess.run(
        ["ip", "netns", "pids", side], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True,
    )
    pids = []
    for pid in result.stdout.split():
        try:
            name = Path("/proc", pid, "comm").read_text().strip()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if name == "charon":
            pids.append(int(pid))
    return pids


def stop():
    """Stop both daemons: first politely, then by force after five seconds."""
    for sig, seconds in ((signal.SIGTERM, 5), (signal.SIGKILL, 2)):
        for side in SIDES:
            for pid in charon_pids(side):
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not any(charon_pids(side) for side in SIDES):
                return
            time.sleep(0.05)
    raise TestbedError("charon is still running")


def wait_for_vici(side, seconds=10):
    """Wait until the daemon accepts connections on its control socket."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_UNIX) as client:
            try:
                client.connect(f"/tmp/{side}.vici")
                return
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
    raise TestbedError(f"charon did not start in {side}")


def start(algorithm, log_level=1, cert_cache=True):
    """(Re)start both daemons with the certificates of `algorithm`."""
    stop()
    deploy(algorithm, log_level, cert_cache)
    launcher = Path(__file__).resolve().parent / "run_charon.py"
    for side in SIDES:
        Path(f"/tmp/{side}.vici").unlink(missing_ok=True)
        subprocess.Popen(
            ["ip", "netns", "exec", side, sys.executable, str(launcher)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
    for side in SIDES:
        wait_for_vici(side)
        in_netns(side, "swanctl", "--load-all")


def initiate():
    """Establish the IKE_SA and its CHILD_SA from the client."""
    return in_netns("client", "swanctl", "--initiate", "--child", CHILD)


def terminate():
    """Close the IKE_SA from the client."""
    in_netns("client", "swanctl", "--terminate", "--ike", CONNECTION)


def run(main):
    """Run `main`, turning the expected errors into a short message."""
    try:
        main()
    except TestbedError as error:
        sys.exit(f"Error: {error}")
    except subprocess.CalledProcessError as error:
        sys.exit(f"Error: command failed ({error.returncode}): {' '.join(error.cmd)}")
    except subprocess.TimeoutExpired as error:
        sys.exit(f"Error: no answer after {error.timeout} s: {' '.join(error.cmd)}")
    except FileNotFoundError as error:
        sys.exit(f"Error: not found: {error.filename}")
