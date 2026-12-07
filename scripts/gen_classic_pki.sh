cat << 'EOF' > scripts/gen_classic_pki.sh
#!/bin/bash
# Exit immediately if any command exits with a non-zero status
set -e

# Define and create the output directory for the classic PKI credentials
OUT_DIR="certs/classic"
mkdir -p "$OUT_DIR"

echo "1. Generating CA private key and self-signed root certificate (ECDSA-256)..."
# Generate a 256-bit ECDSA private key for the Certificate Authority in PEM format
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/ca-key.pem"

# Issue a self-signed CA root certificate valid for 10 years (3650 days)
pki --self --ca --lifetime 3650 --in "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=Classic-Root-CA" \
    --outform pem > "$OUT_DIR/ca-cert.pem"

echo "2. Generating Server private key and certificate (10.0.0.1)..."
# Generate a 256-bit ECDSA private key for the IPsec server
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/server-key.pem"

# Extract the public key and sign the server certificate using the Root CA
# Includes Subject Alternative Names (SAN) for IP/FQDN matching and serverAuth flag
pki --pub --in "$OUT_DIR/server-key.pem" --type ecdsa | \
    pki --issue --lifetime 365 --cacert "$OUT_DIR/ca-cert.pem" \
    --cakey "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=server.tfg.local" \
    --san "10.0.0.1" --san "server.tfg.local" \
    --flag serverAuth --outform pem > "$OUT_DIR/server-cert.pem"

echo "3. Generating Client private key and certificate (10.0.0.2)..."
# Generate a 256-bit ECDSA private key for the IPsec client
pki --gen --type ecdsa --size 256 --outform pem > "$OUT_DIR/client-key.pem"

# Extract the public key and sign the client certificate using the Root CA
# Includes SANs for client identification and clientAuth flag
pki --pub --in "$OUT_DIR/client-key.pem" --type ecdsa | \
    pki --issue --lifetime 365 --cacert "$OUT_DIR/ca-cert.pem" \
    --cakey "$OUT_DIR/ca-key.pem" \
    --dn "C=ES, O=TFG-PQC, CN=client.tfg.local" \
    --san "10.0.0.2" --san "client.tfg.local" \
    --flag clientAuth --outform pem > "$OUT_DIR/client-cert.pem"

echo "Classic PKI successfully generated in $OUT_DIR"
EOF

chmod +x scripts/gen_classic_pki.sh
./scripts/gen_classic_pki.sh
