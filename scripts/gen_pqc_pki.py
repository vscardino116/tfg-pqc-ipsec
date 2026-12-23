#!/usr/bin/env python3
"""Generate and verify one standalone PKI per ML-DSA variant in certs/pqc."""
from pathlib import Path

from pki_common import create_ca, create_end_entity, run, verify

ALGORITHMS = ["mldsa44", "mldsa65", "mldsa87"]
BASE_DIR = Path("certs/pqc")


def main():
    print("=== Generating Standalone ML-DSA PKIs ===", flush=True)

    for alg in ALGORITHMS:
        out_dir = BASE_DIR / alg
        out_dir.mkdir(parents=True, exist_ok=True)
        print(f"[*] Processing algorithm: {alg} -> {out_dir}", flush=True)

        key_args = ["--type", alg]
        create_ca(out_dir, key_args, f"Root-CA-{alg}")
        for name in ("server", "client"):
            create_end_entity(out_dir, name, key_args, [f"{name}.tfg.local"])
        for name in ("server", "client"):
            verify(out_dir, name)

    print("=== All ML-DSA PKIs generated and verified successfully ===")


if __name__ == "__main__":
    run(main)
