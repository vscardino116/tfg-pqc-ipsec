# Post-Quantum Cryptography (PQC) Authentication in IPsec/IKEv2

Bachelor's Thesis (TFG) experimental testbed evaluating Post-Quantum Cryptography digital signature algorithms (**ML-DSA**, **SLH-DSA**) and hybrid schemes against classical **ECDSA** baselines in **IPsec/IKEv2** tunnels (RFC 7296 / RFC 9370).

## 1. Testbed Architecture
- **Cryptographic Backend (`OpenSSL 3.5.9`):** Native support for NIST PQC standards (`ML-DSA-44/65/87`, `SLH-DSA`, `ML-KEM`).
- **IKEv2 Daemon (`strongSwan 6.1.0`):** Compiled with `--enable-openssl` and `--enable-kernel-libipsec` (user-space ESP via `ipsec0` TUN device for WSL2 compatibility).
- **Network Isolation (`ip netns` + `veth`):** Isolated `server` (`10.0.0.1/24`) and `client` (`10.0.0.2/24`) namespaces connected via virtual Ethernet.
- **Process Isolation (`unshare -m`):** Private `/var/run` `tmpfs` mount per daemon with dedicated VICI sockets (`/tmp/server.vici`, `/tmp/client.vici`).

## 2. Repository Structure
- `configs/`: `swanctl` initiator and responder configurations (`server_ecdsa.conf`, `client_ecdsa.conf`).
- `scripts/`: PKI generation (`gen_classic_pki.sh`) and namespace setup (`setup_netns.sh`).
- `certs/` & `results/`: Local PKI keys and logs (excluded from Git via `.gitignore`).

## 3. Quick Start (Classical ECDSA Baseline)
1. Generate PKI: `./scripts/gen_classic_pki.sh`
2. Setup network: `sudo ./scripts/setup_netns.sh`
3. Deploy certs to `/etc/netns/{server,client}/swanctl/` and launch isolated `charon` daemons via `unshare -m`.
4. Load and initiate: `sudo ip netns exec client /usr/sbin/swanctl --initiate --child net-net`

## 4. Roadmap
- [x] Compile strongSwan 6.1 with OpenSSL 3.5.9 and `kernel-libipsec` on WSL2
- [x] Build automated classical PKI generator (`ECDSA P-256`)
- [x] Configure dual-namespace virtual testbed with isolated VICI sockets
- [x] Establish and verify classical IKEv2/IPsec baseline tunnel
- [ ] Generate pure Post-Quantum PKIs (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA`)
- [ ] Benchmark `IKE_AUTH` latency, packet sizes, and IP fragmentation
