# PQC Readiness & CBOM Generator (Self-Hosted Edition)

Self-hosted **Post-Quantum Cryptography (PQC) Readiness & Cryptographic Bill of Materials (CBOM) Generator** designed for on-premise / self-hosted deployment with Docker Compose — **no external SSO / Google login required**.

---

## 🎬 Demo Video Walkthrough (1080p Studio Demo · English Voiceover · 2m 53s)

[![Watch PQC Readiness & CBOM Generator Studio Demo](docs/demo-thumbnail.png)](https://github.com/KPMPK/pqc-cbom-selfhost/releases/download/v1.0-demo/pqc-cbom-demo-1080p.mp4)

- **Watch / Download 1080p HD (11.3 MB · GitHub Release):** [`pqc-cbom-demo-1080p.mp4`](https://github.com/KPMPK/pqc-cbom-selfhost/releases/download/v1.0-demo/pqc-cbom-demo-1080p.mp4)
- **Compact MP4 inside Repo (6.3 MB):** [`docs/pqc-cbom-demo-en.mp4`](docs/pqc-cbom-demo-en.mp4)
- **English Subtitles & Script:** [`docs/pqc-cbom-demo-en.srt`](docs/pqc-cbom-demo-en.srt) · [`docs/pqc-cbom-demo-en-script.txt`](docs/pqc-cbom-demo-en-script.txt)

*Covers: Unified Level-3 **Generate CBOM** batch scan (`f5.com`, `google.com`, `facebook.com`, `github.com`), 5-tier Server PQC Policies (**PQ-only**, **Hybrid-only**, **Hybrid-preferred**, **Client-driven**, **Classical Only**) with Supported Named Groups & TLS 1.0/1.1 warnings, inline **CycloneDX v1.6 JSON** audit + **Single & Multi-Domain CBOM JSON download** (`⬇ Download JSON` & `⬇ Download Selected CBOM`), **Multi-Domain A4 PDF Assessment Report**, and **XC Recon (BYOK)** subdomain discovery + 134-endpoint parallel CBOM scan with Policy Filtering.*

---

## Key Capabilities

- **Direct FQDN / IP & Custom TLS Port Scanning (`Generate CBOM`):** Assess public FQDNs, internal hostnames, or IPv4/IPv6 VIPs across port `443` or custom TLS ports (e.g. `443, 8443`) — up to 5,000 endpoints per batch.
- **Full Level-3 SSL Labs-Grade CBOM Audit (Always On):** Every `Generate CBOM` run automatically enumerates all accepted Cipher Suites per TLS version (`1.3` / `1.2` / `1.1` / `1.0`) with `WEAK` / No-FS flags, probes 15 Supported Named Groups (PQC + Classical), emits Hash OIDs (`SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`), and captures Full Dual-Cert (`ECDSA + RSA`) X.509 Certificate Chains.
- **Active Post-Quantum Probing (OpenSSL 3.5.7 + `liboqs` / `oqsprovider`):** Transmits genuine NIST FIPS 203 ML-KEM hybrid & pure key shares (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`) and classifies servers into 5 policy tiers:
  - **PQ-only** (Purple — pure ML-KEM enforced; rejects hybrid & classical)
  - **Hybrid-only** (Green — Hybrid PQC enforced; rejects classical)
  - **Hybrid-preferred** (Yellow — server prioritizes Hybrid via HRR; classical fallback OK)
  - **Client-driven** (Orange — supports PQC/Hybrid, follows client group order)
  - **Classical Only** (Red — no PQC support)
- **Parallel TLS 1.0 / 1.1 / 1.2 / 1.3 Detection:** Identifies all accepted TLS versions and flags deprecated TLS 1.0 / 1.1 (RFC 8996).
- **XC Recon Integration (Optional BYOK):** Discover subdomains across custom ports using your personal XC Recon API key (encrypted at rest inside `/data`).
- **Audit-Ready Outputs (`Asset Inventory`):** Export schema-validated **Level-3 OWASP CycloneDX v1.6 CBOM JSON** (all 4 asset types, official OIDs, `classicalSecurityLevel`, and `nistQuantumSecurityLevel` — compatible with sbomify, OWASP Sunshine & CBOMkit) and **English A4 Assessment Reports (`Download Report`)**.
- **Interactive Presentation Guide (`How It Works`):** Built-in Flowscape-style interactive architecture walkthrough, live 3-level PQC policy simulator, and NIST Quantum Security Levels (0–5) reference table.

---

## Prerequisites

- Docker Engine 24+ and Docker Compose v2 (`docker compose`)
- Outbound internet access during initial `docker compose build` (to download Python packages, `liboqs`, and `oqs-provider`)

---

## Quick Start (Self-Hosted Installation)

```bash
# 1. Clone this repository
git clone https://github.com/KPMPK/pqc-cbom-selfhost.git
cd pqc-cbom-selfhost

# 2. (Optional) Customize port or organization name
cp .env.example .env

# 3. Build and start the container (first build compiles liboqs + oqs-provider, ~3-5 min)
docker compose up -d --build
```

Verify the service is healthy:

```bash
docker compose ps
curl http://localhost:8080/healthz
# Expected output: {"status": "ok"}
```

Open **`http://<your-server-ip>:8080`** in your browser to start scanning immediately.

---

## Updating to a Newer Release

```bash
git pull
docker compose up -d --build
```

Your scan history, Asset Inventory (`pqc.db`), and encrypted XC Recon BYOK key are stored in the persistent Docker volume `pqc_data` (`/data`) and are preserved across upgrades.

---

## Stopping & Management

```bash
# View logs
docker compose logs -f

# Restart
docker compose restart

# Stop (keeps /data volume intact)
docker compose down
```

> **Reverse Proxy / HTTPS Note:** If you expose this tool behind an internal reverse proxy (e.g., F5 BIG-IP, NGINX, or Envoy) with TLS termination, forward traffic to `http://<docker-host>:8080` and preserve the `Host` header.
