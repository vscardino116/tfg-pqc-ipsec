# PKI & Digital Signature Benchmark Report (Baseline vs. ML-DSA)

## 1. Executive Summary
This report documents the initial experimental phase of the Bachelor's Thesis (TFG) on Post-Quantum Cryptography (PQC) authentication in IPsec/IKEv2. Using **strongSwan 6.1.0** compiled with **OpenSSL 3.5.9** (`--enable-openssl`, `--enable-kernel-libipsec`) inside an isolated dual-namespace Linux testbed (`server` at `10.0.0.1` and `client` at `10.0.0.2`), we generated and verified X.509 certificate chains for both classical **ECDSA P-256** and standardized **ML-DSA** (FIPS 204) variants.

### Key Milestones Completed
1. **Isolated Testbed Architecture:** Deployed `server` and `client` network namespaces linked via a `veth` pair, using private `/var/run` `tmpfs` mounts (`unshare -m`) and independent VICI sockets (`/tmp/server.vici`, `/tmp/client.vici`).
2. **Classical Baseline Verified:** Established an end-to-end IKEv2/IPsec tunnel (`tfg-tunnel`) authenticated with `ECDSA P-256` certificates and `AES-128-GCM` / `X25519`.
3. **Standalone PQC PKIs Generated:** Created and validated Root CA and end-entity certificates for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.
4. **Backend Support Findings:** Confirmed native support in `strongSwan 6.1 + OpenSSL 3.5.9` for standalone `ML-DSA`. While OpenSSL 3.5.9 supports `SLH-DSA` primitives natively, `strongSwan` currently lacks X.509/IKEv2 OID mappings for `SLH-DSA`, and the default OpenSSL provider does not yet implement RFC 10073 composite signature builders (`mldsa+ecdsa`).

---

## 2. Cryptographic Artifact & Signature Size Comparison

The following table compares standard cryptographic sizes (Public Key and Signature bytes per FIPS 186-5 / FIPS 204) alongside the empirical **X.509 PEM Certificate sizes** generated on our testbed (`server-cert.pem`):

| Algorithm | Standard | NIST Security Level | Public Key Size | Signature Size | Measured X.509 Cert (PEM) | Cert Size Overhead vs. ECDSA |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **ECDSA P-256** | FIPS 186-5 | Classical (~128-bit) | 64 B | 64 B | **676 B** | 1.0x (Baseline) |
| **ML-DSA-44** | FIPS 204 | Level 1 (AES-128 eq.) | 1,312 B | 2,420 B | **5,632 B (5.5 KB)** | ~8.3x |
| **ML-DSA-65** | FIPS 204 | Level 3 (AES-192 eq.) | 1,952 B | 3,309 B | **7,680 B (7.5 KB)** | ~11.4x |
| **ML-DSA-87** | FIPS 204 | Level 5 (AES-256 eq.) | 2,592 B | 4,627 B | **11,264 B (11.0 KB)** | ~16.6x |

---

## 3. Protocol Impact Analysis (`IKE_AUTH`)
* **MTU & Fragmentation:** Standard Ethernet links enforce a **1500-byte MTU**. While the classical `ECDSA P-256` `IKE_AUTH` exchange fits within a single UDP datagram, `ML-DSA` certificates and signatures exceed the MTU by an order of magnitude.
* **IKEv2 Fragmentation (RFC 7383):** During `IKE_AUTH`, transmitting the end-entity certificate plus the `AUTH` payload signature requires splitting the IKEv2 message into **6 to 10 UDP fragments** per peer depending on the ML-DSA parameter set, which will be quantified via `tcpdump` PCAP captures in the next experimental phase.
