# PKI & Digital Signature Benchmark Report (Baseline vs. ML-DSA)

## 1. Executive Summary
This report documents the initial experimental phase of the Bachelor's Thesis (TFG) on Post-Quantum Cryptography (PQC) authentication in IPsec/IKEv2. Using a **strongSwan development build (reports 6.1.0, see note below)** compiled with **OpenSSL 3.5.9** (`--enable-openssl`, `--enable-kernel-libipsec`) inside an isolated dual-namespace Linux testbed (`server` at `10.0.0.1` and `client` at `10.0.0.2`), we generated and verified X.509 certificate chains for both classical **ECDSA P-256** and standardized **ML-DSA** (FIPS 204) variants.

> **Version note:** The installed binaries identify themselves as `6.1.0`, but the tagged 6.1.0 release has no ML-DSA support. It was added upstream afterwards and first released in 6.2.0 (December 2026). The testbed therefore appears to run a Git snapshot taken between both releases. The exact commit still has to be recorded for reproducibility.

### Key Milestones Completed
1. **Isolated Testbed Architecture:** Deployed `server` and `client` network namespaces linked via a `veth` pair, using private `/var/run` `tmpfs` mounts (`unshare -m`) and independent VICI sockets (`/tmp/server.vici`, `/tmp/client.vici`).
2. **Classical Baseline Verified:** Established an end-to-end IKEv2/IPsec tunnel (`tfg-tunnel`) authenticated with `ECDSA P-256` certificates and `AES-128-GCM` / `X25519`.
3. **Standalone PQC PKIs Generated:** Created and validated Root CA and end-entity certificates for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.
4. **Backend Support Findings:** Confirmed support in this strongSwan build with OpenSSL 3.5.9 for standalone `ML-DSA`. While OpenSSL 3.5.9 supports `SLH-DSA` primitives natively, `strongSwan` currently lacks X.509/IKEv2 OID mappings for `SLH-DSA`, and the default OpenSSL provider does not implement RFC 10073 composite signatures (`mldsa+ecdsa`). strongSwan provides these through its own `compsigs` plugin (released in 6.2.0), and the installed `pki` manual already lists composite key types. Whether they work on this build has not been tested yet.

---

## 2. Cryptographic Artifact & Signature Size Comparison

The following table compares standard cryptographic sizes (Public Key and Signature bytes per FIPS 186-5 / FIPS 204) alongside the empirical **X.509 PEM Certificate sizes** generated on our testbed (`server-cert.pem`):

| Algorithm | Standard | NIST Security Category | Public Key Size | Signature Size | Measured X.509 Cert (PEM) | Cert Size Overhead vs. ECDSA |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **ECDSA P-256** | FIPS 186-5 | Classical (~128-bit) | 64 B | 64 B | **676 B** | 1.0x (Baseline) |
| **ML-DSA-44** | FIPS 204 | Category 2 (SHA-256 collision eq.) | 1,312 B | 2,420 B | **5,535 B** | ~8.2x |
| **ML-DSA-65** | FIPS 204 | Category 3 (AES-192 eq.) | 1,952 B | 3,309 B | **7,607 B** | ~11.3x |
| **ML-DSA-87** | FIPS 204 | Category 5 (AES-256 eq.) | 2,592 B | 4,627 B | **10,255 B** | ~15.2x |

---

## 3. Protocol Impact Analysis (`IKE_AUTH`)
* **MTU & Fragmentation:** Standard Ethernet links enforce a **1500-byte MTU**. While the classical `ECDSA P-256` `IKE_AUTH` exchange fits within a single UDP datagram, an `ML-DSA` certificate (DER-encoded, as sent on the wire) plus one signature takes about 6.5 KB (`ML-DSA-44`), 8.9 KB (`ML-DSA-65`) or 12.2 KB (`ML-DSA-87`), i.e. roughly 4 to 8 times the MTU.
* **IKEv2 Fragmentation (RFC 7383):** During `IKE_AUTH`, transmitting the end-entity certificate plus the `AUTH` payload signature requires splitting the IKEv2 message. With strongSwan's default `fragment_size` of 1280 bytes, we estimate about **6, 8 and 11 UDP fragments** per peer for `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. These are calculated values, to be measured via `tcpdump` PCAP captures in the next experimental phase.
