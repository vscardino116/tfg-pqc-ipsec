#!/bin/bash
set -e

OUT_DIR="certs/classic"
mkdir -p "$OUT_DIR"

echo "1. Generando clave privada y certificado raíz de la CA (ECDSA-256)..."
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/ca-key.pem"
pki --self --ca --lifetime 3650 --in "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=Classic-Root-CA" \
    --outform pem > "$OUT_DIR/ca-cert.pem"

echo "2. Generando clave y certificado para el Servidor (10.0.0.1)..."
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/server-key.pem"
pki --pub --in "$OUT_DIR/server-key.pem" --type ecdsa | \
    pki --issue --lifetime 365 --cacert "$OUT_DIR/ca-cert.pem" \
    --cakey "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=server.tfg.local" \
    --san "10.0.0.1" --san "server.tfg.local" \
    --flag serverAuth --outform pem > "$OUT_DIR/server-cert.pem"

echo "3. Generando clave y certificado para el Cliente (10.0.0.2)..."
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/client-key.pem"
pki --pub --in "$OUT_DIR/client-key.pem" --type ecdsa | \
    pki --issue --lifetime 365 --cacert "$OUT_DIR/ca-cert.pem" \
    --cakey "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=client.tfg.local" \
    --san "10.0.0.2" --san "client.tfg.local" \
    --flag clientAuth --outform pem > "$OUT_DIR/client-cert.pem"

echo "PKI clásica generada correctamente en $OUT_DIR"
