# Post-Quantum Cryptography (PQC) Authentication in IPsec/IKEv2

Bachelor's Thesis (TFG) experimental testbed evaluating Post-Quantum Cryptography digital signature algorithms (**ML-DSA**, **SLH-DSA**) and hybrid schemes against classical **ECDSA** baselines in **IPsec/IKEv2** tunnels (RFC 7296 / RFC 9370).

## 1. Testbed Architecture
- **Cryptographic Backend (`OpenSSL 3.5.9`):** Native support for NIST PQC standards (`ML-DSA-44/65/87`, `SLH-DSA`, `ML-KEM`).
- **IKEv2 Daemon (`strongSwan`, development build reporting `6.1.0`):** ML-DSA support is not in the tagged 6.1.0 release; it was first released in 6.2.0. Built from commit `e7573555010415c0e743dbaed72cf77a98d406b4` (2026-12-02). Compiled with `--enable-openssl` and `--enable-kernel-libipsec` (user-space ESP via `ipsec0` TUN device for WSL2 compatibility).
- **Network Isolation (`ip netns` + `veth`):** Isolated `server` (`10.0.0.1/24`) and `client` (`10.0.0.2/24`) namespaces connected via virtual Ethernet.
- **Tunnel Endpoints:** `10.1.0.0/24` behind the server and `10.2.0.0/24` behind the client. They differ from the IKE addresses because `kernel-libipsec` rejects a CHILD_SA whose traffic selector is the IKE peer itself.
- **Process Isolation:** Private `/var/run` `tmpfs` mount per daemon (`run_charon.py`) with dedicated VICI sockets (`/tmp/server.vici`, `/tmp/client.vici`).

## 2. Repository Structure
- `configs/`: `swanctl` initiator and responder configurations (`server.conf`, `client.conf`), shared by all algorithms: only the certificates change.
- `scripts/`: PKI generation (`gen_classic_pki.py`, `gen_pqc_pki.py`), namespace setup (`setup_netns.py`), tunnel (`tunnel.py`) and `IKE_AUTH` measurement (`measure_ike_auth.py`).
- `results/`: Experimental reports (`pki_size_report.md`) and `IKE_AUTH` measurements (`ike_auth/<date>/`: `raw.csv`, `summary.csv`, `metadata.json`).
- `certs/`: Local PKI keys and certificates (excluded from Git via `.gitignore`).

## 3. Quick Start
1. Generate the PKIs: `./scripts/gen_classic_pki.py` and `./scripts/gen_pqc_pki.py`
2. Bring the tunnel up: `sudo ./scripts/tunnel.py up ecdsa` (or `mldsa44`, `mldsa65`, `mldsa87`). It creates the network if needed, installs the certificates, starts both daemons and checks the tunnel with pings.
3. Stop it: `sudo ./scripts/tunnel.py down`

## 4. Measuring `IKE_AUTH`
`sudo ./scripts/measure_ike_auth.py` establishes the tunnel 1000 times per algorithm (10 rounds of 100). `--help` lists the options, and the header of the script defines each column.

- **`max_packet = 20000`:** charon drops messages over 10000 bytes by default, so ML-DSA-87 (about 13000 bytes) cannot authenticate without raising it. The value is the same for all algorithms.
- **`cert_cache = no`:** by default charon remembers the certificates it has verified, and only the first tunnel would pay for the CA signature. `--cert-cache` turns the cache back on.
- **Fragments** are IKEv2 fragments (RFC 7383), of at most 1280 bytes each. Fragments made by IP itself are counted in a separate column.
- Both ends run on the same machine without network delay, so the latency is mostly computation.

## 5. Roadmap
- [x] Compile strongSwan (development build reporting 6.1.0) with OpenSSL 3.5.9 and `kernel-libipsec` on WSL2
- [x] Build automated classical PKI generator (`ECDSA P-256`)
- [x] Configure dual-namespace virtual testbed with isolated VICI sockets
- [x] Establish and verify classical IKEv2/IPsec baseline tunnel
- [x] Generate pure ML-DSA PKIs (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- [x] Record the exact strongSwan commit
- [ ] Generate an `SLH-DSA` PKI (no strongSwan X.509/IKEv2 support yet)
- [ ] Test composite `ML-DSA` + `ECDSA` certificates
- [x] Establish an IKEv2/IPsec tunnel authenticated with `ML-DSA`
- [ ] Benchmark `IKE_AUTH` latency, packet sizes, and IP fragmentation
