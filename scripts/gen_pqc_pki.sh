#!/bin/bash
set -e

ALGORITHMS=("mldsa44" "mldsa65" "mldsa87")
BASE_DIR="certs/pqc"

echo "=== Generating Standalone ML-DSA PKIs ==="

for ALG in "${ALGORITHMS[@]}"; do
    OUT_DIR="$BASE_DIR/$ALG"
    mkdir -p "$OUT_DIR"
    echo "[*] Processing algorithm: $ALG -> $OUT_DIR"

    pki --gen --type "$ALG" --outform pem > "$OUT_DIR/ca-key.pem"
    pki --self --ca --lifetime 3650 \
        --in "$OUT_DIR/ca-key.pem" \
        --dn "C=ES, O=TFG-PQC, CN=Root-CA-$ALG" \
        --outform pem > "$OUT_DIR/ca-cert.pem"

    pki --gen --type "$ALG" --outform pem > "$OUT_DIR/server-key.pem"
    pki --pub --in "$OUT_DIR/server-key.pem" --outform pem | \
        pki --issue --lifetime 365 \
            --cacert "$OUT_DIR/ca-cert.pem" \
            --cakey "$OUT_DIR/ca-key.pem" \
            --dn "C=ES, O=TFG-PQC, CN=server.tfg.local" \
            --san "server.tfg.local" \
            --flag serverAuth \
            --outform pem > "$OUT_DIR/server-cert.pem"

    pki --gen --type "$ALG" --outform pem > "$OUT_DIR/client-key.pem"
    pki --pub --in "$OUT_DIR/client-key.pem" --outform pem | \
        pki --issue --lifetime 365 \
            --cacert "$OUT_DIR/ca-cert.pem" \
            --cakey "$OUT_DIR/ca-key.pem" \
            --dn "C=ES, O=TFG-PQC, CN=client.tfg.local" \
            --san "client.tfg.local" \
            --flag clientAuth \
            --outform pem > "$OUT_DIR/client-cert.pem"

    pki --verify --in "$OUT_DIR/server-cert.pem" --cacert "$OUT_DIR/ca-cert.pem"
    pki --verify --in "$OUT_DIR/client-cert.pem" --cacert "$OUT_DIR/ca-cert.pem"
done

echo "=== All ML-DSA PKIs generated and verified successfully ==="
