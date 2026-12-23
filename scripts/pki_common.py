"""Shared helpers to build a strongSwan PKI (root CA, server and client)."""
import subprocess
import sys
from pathlib import Path

DN_PREFIX = "C=ES, O=TFG-PQC"
CA_LIFETIME_DAYS = "3650"
CERT_LIFETIME_DAYS = "365"


def pki(*args, stdin=None):
    """Run a `pki` subcommand and return its standard output as bytes."""
    result = subprocess.run(
        ["pki", *map(str, args)], input=stdin, stdout=subprocess.PIPE, check=True
    )
    return result.stdout


def generate_key(path, key_args):
    """Generate a private key in PEM format."""
    path.write_bytes(pki("--gen", *key_args, "--outform", "pem"))


def create_ca(out_dir, key_args, common_name):
    """Generate the CA key and its self-signed root certificate."""
    generate_key(out_dir / "ca-key.pem", key_args)
    cert = pki(
        "--self", "--ca", "--lifetime", CA_LIFETIME_DAYS,
        "--in", out_dir / "ca-key.pem",
        "--dn", f"{DN_PREFIX}, CN={common_name}",
        "--outform", "pem",
    )
    (out_dir / "ca-cert.pem").write_bytes(cert)


def create_end_entity(out_dir, name, key_args, sans):
    """Generate the key of `name` (server or client) and sign its certificate."""
    key_path = out_dir / f"{name}-key.pem"
    generate_key(key_path, key_args)

    # Extract the public key and have the root CA sign it. The SANs are what
    # strongSwan matches against the IKE identity.
    public_key = pki("--pub", "--in", key_path, "--outform", "pem")
    san_args = [arg for san in sans for arg in ("--san", san)]
    cert = pki(
        "--issue", "--lifetime", CERT_LIFETIME_DAYS,
        "--cacert", out_dir / "ca-cert.pem",
        "--cakey", out_dir / "ca-key.pem",
        "--dn", f"{DN_PREFIX}, CN={name}.tfg.local",
        *san_args,
        "--flag", f"{name}Auth",
        "--outform", "pem",
        stdin=public_key,
    )
    (out_dir / f"{name}-cert.pem").write_bytes(cert)


def verify(out_dir, name):
    """Check a certificate against the root CA; fails if it is not trusted."""
    subprocess.run(
        ["pki", "--verify", "--in", str(out_dir / f"{name}-cert.pem"),
         "--cacert", str(out_dir / "ca-cert.pem")],
        check=True,
    )


def run(main):
    """Run `main`, turning a failed command into a short error message."""
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Error: command failed ({error.returncode}): {' '.join(error.cmd)}")
    except FileNotFoundError as error:
        sys.exit(f"Error: not found: {error.filename}")
