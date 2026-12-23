#!/usr/bin/env python3
"""Generate the classical PKI (ECDSA P-256) in certs/classic."""
from pathlib import Path

from pki_common import create_ca, create_end_entity, run

OUT_DIR = Path("certs/classic")
KEY_ARGS = ["--type", "ecdsa", "--size", "256"]


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    print("1. Generating CA private key and self-signed root certificate (ECDSA-256)...", flush=True)
    create_ca(OUT_DIR, KEY_ARGS, "Classic-Root-CA")

    print("2. Generating Server private key and certificate (10.0.0.1)...", flush=True)
    create_end_entity(OUT_DIR, "server", KEY_ARGS, ["10.0.0.1", "server.tfg.local"])

    print("3. Generating Client private key and certificate (10.0.0.2)...", flush=True)
    create_end_entity(OUT_DIR, "client", KEY_ARGS, ["10.0.0.2", "client.tfg.local"])

    print(f"Classic PKI successfully generated in {OUT_DIR}")


if __name__ == "__main__":
    run(main)
