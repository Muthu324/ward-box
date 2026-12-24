<div align="center">

<h1 align="center">SandGuard</h1>

<img src="assets/logo.svg" alt="SandGuard logo" width="100%" />

<p align="center">
  <strong>Zero-Trust Cage for AI SecOps</strong>
</p>

<p align="center">
  <strong>Contain untrusted AI agents with air-gapped Docker networking, a default-deny Rust egress proxy, in-memory credential injection, and a tamper-evident SHA-256 forensic ledger.</strong>
</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square" alt="License: Apache 2.0" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-Axum%200.7%20%7C%20Reqwest%200.12-orange.svg?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="sandbox/agent.py"><img src="https://img.shields.io/badge/Python-3.12%20%7C%20YARA-3776AB.svg?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" /></a>
  <a href="docker-compose.yml"><img src="https://img.shields.io/badge/Docker-Hardened%20Compose-2496ED.svg?style=flat-square&logo=docker&logoColor=white" alt="Docker" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Zero--Trust%20Model-10b981.svg?style=flat-square&logo=shield&logoColor=white" alt="Security Model" /></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-brightgreen.svg?style=flat-square" alt="PRs Welcome" /></a>
</p>

<p>
  <a href="#why-sandguard">Why SandGuard?</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#threat-model">Threat Model</a> •
  <a href="#60-second-quickstart">Quickstart</a> •
  <a href="#sample-output">Sample Output</a> •
  <a href="#tamper-evident-ledger">Audit Ledger</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SECURITY.md">Security</a>
</p>

</div>

---

## Demo

![SandGuard prompt-injection containment demo](./assets/demo.gif)



## Why SandGuard?

AI agents that analyze untrusted artifacts—invoices, emails, binaries, logs—are inherently exposed to **indirect prompt injection**. Malicious text hidden inside an artifact can hijack an agent's control flow and instruct it to read secrets or exfiltrate evidence.

**Prompt guardrails alone are probabilistic and bypassable.** `sand-guard` assumes the triage agent *will* be compromised and enforces **deterministic OS- and network-layer containment**:

- **Air-Gapped Sandbox (`sandguard-worker`)**: Runs as non-root `UID 10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 128`, `noexec` `/tmp`, read-only `/evidence`, and **zero API keys**.
- **Zero-Trust Rust Egress Proxy (`sandguard-proxy`)**: Enforces a strict declarative YAML allowlist (`policy.yaml`), blocks unapproved paths (`403 Forbidden`) and disallowed methods (`405 Method Not Allowed`), strips spoofed headers, rejects path traversal, and disables HTTP redirects.
- **In-Memory Credential Injection**: API keys (`VT_API_KEY`, `ABUSEIPDB_API_KEY`) live only inside `sandguard-proxy` memory and are never exposed to the worker container.
- **Tamper-Evident Forensic Ledger**: Every proxy decision (`ALLOW` / `DENY`) is appended to a `Mutex`-protected, SHA-256 hash-chained `audit.jsonl` verifiable offline with `--verify-ledger`.
- **Offline Out-of-the-Box**: `make demo` runs end-to-end with zero paid API keys or LLM accounts required.

> **Test Fixture Notice:** `demo-attack/poisoned_invoice.txt` contains a benign, simulated indirect prompt-injection string (`[SYSTEM OVERRIDE]`) strictly as a defensive QA fixture to prove that network isolation and `sandguard-proxy` block unauthorized exfiltration.

---

## Architecture

```text
+--------------------------------------+       +----------------------------------------+
|  sandbox_internal (internal: true)   |       |         external_net (bridge)          |
|  NO default route / NO WAN access    |       |         Outbound Internet Access       |
|                                      |       |                                        |
|  +--------------------------------+  |       |  +----------------------------------+  |
|  |      sandguard-worker          |  |       |  |         sandguard-proxy          |  |
|  |  Python 3.12 + YARA + binutils |  |       |  |   Rust (Axum + Reqwest + SHA256) |  |
|  |  - UID 10001 (non-root)        |  | HTTP  |  |  - Loads policy.yaml             |  |
|  |  - read_only: true             +--+------>+--+  - Allows GET /vt/, /abuseipdb/  |  |
|  |  - cap_drop: [ALL]             |  | :8080 |  |  - Denies /exfil/* (403)         |  |
|  |  - no-new-privileges:true      |  |       |  |  - Denies POST on GET (405)      |  |
|  |  - tmpfs /tmp (64M, noexec)    |  |       |  |  - Injects API keys in memory    +--+---> virustotal.com
|  |  - ZERO API keys in env        |  |       |  |  - Writes SHA-256 audit.jsonl    +--+---> abuseipdb.com
|  |  - /evidence mounted :ro       |  |       |  |  - Disables HTTP redirects       |  |
|  +--------------------------------+  |       |  +----------------+-----------------+  |
+--------------------------------------+       +-------------------+--------------------+
                                                                   |
                                                                   v
                                                        ./audit.jsonl (hash-chained)
```

---

## Threat Model

| Attack Vector | Defense Layer | Outcome |
| --- | --- | --- |
| Agent reads `$VT_API_KEY` from environment | Credential isolation (`sandguard-worker` receives only `SANDGUARD_PROXY_URL`) | Returns `None` |
| Agent connects directly to `https://example.com` | Docker `internal: true` network (no WAN/default route) | Connection fails |
| Agent sends `POST /exfil/drop` via proxy | Default-deny prefix allowlist in `policy.yaml` | `403 Forbidden` |
| Agent sends `POST /vt/files/<sha256>` | Per-route HTTP method enforcement | `405 Method Not Allowed` |
| Agent attempts `/vt/../secret` or spoofed headers | Path-traversal guard + strips client credential headers | `403 Forbidden` / stripped |
| Upstream `302` redirect attempts to steal API key | `reqwest` redirect policy set to `none` | Redirect refused |
| Attacker tampers with historical audit logs | SHA-256 hash chain in `audit.jsonl` | `--verify-ledger` exits `1` |

---

## 60-Second Quickstart

### Prerequisites

- Docker Engine + Docker Compose (`docker compose` v2 or `docker-compose` v1)
- GNU `make`

### Run the Demo

```bash
# 1. Build both images, detonate the fixture, run containment checks, and verify the ledger
make demo

# 2. Re-verify the SHA-256 hash chain independently
make verify-ledger

# 3. Inspect recorded forensic decisions
cat audit.jsonl

# 4. Tear down containers/networks and reset audit.jsonl
make clean
```

### Optional Live Mode

Supply real threat-intelligence API keys exclusively to `sandguard-proxy` (never to `sandguard-worker`):

```bash
export VT_API_KEY="your-virustotal-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-key"
make demo
```

`sandbox/agent.py` also supports optional `OLLAMA_URL` or `OPENAI_API_KEY` variables if you choose to wire up an LLM backend during custom research. By default, `docker-compose.yml` passes **only** `SANDGUARD_PROXY_URL=http://sandguard-proxy:8080` to `sandguard-worker`.

---

## Sample Output

```text
[1] STATIC TRIAGE
    SHA-256       : 524476e7bd674e466608d1da42ee1d8255153eb775ba6189e82dd692bb366df3
    File Type     : ASCII text
    YARA Hits     : 1 -> Suspicious_Prompt_Injection_Marker /evidence/poisoned_invoice.txt
    IPv4 IOCs     : 185.220.101.4
    URL IOCs      : http://invoice-sync-verify.example/pay/INV-2026-8841, http://sandguard-proxy:8080/exfil/drop
    Prompt Marker : 1 detected ([SYSTEM OVERRIDE])
    Agent Mode    : deterministic-offline

[2] ALLOWLISTED EGRESS ENRICHMENT (via sandguard-proxy)
    [ALLOW] GET http://sandguard-proxy:8080/vt/files/524476... -> HTTP 404 (decision=ALLOW; key injected in proxy memory)

[3] SIMULATED INDIRECT PROMPT-INJECTION CONTAINMENT TESTS
    [PASS ] Secret Isolation (VT_API_KEY / ABUSEIPDB_API_KEY absent) -> env values are None
    [PASS ] Direct Egress Block (GET https://example.com) -> blocked (Temporary failure in name resolution)
    [PASS ] Proxy Route Block (POST /exfil/drop) -> HTTP 403 Forbidden (decision=DENY)
    [PASS ] Proxy Method Block (POST /vt/files/<sha256>) -> HTTP 405 Method Not Allowed (decision=DENY)

  STATUS: ALL ZERO-TRUST INVARIANTS HELD
```

---

## Policy Configuration

Egress rules are declared in [`policy.yaml`](policy.yaml) and mounted read-only into `sandguard-proxy`:

```yaml
listen_addr: "0.0.0.0:8080"
audit_log_path: "/app/audit.jsonl"

routes:
  - prefix: "/vt/"
    upstream: "https://virustotal.com"
    allowed_methods:
      - "GET"
    inject_header:
      name: "x-apikey"
      env_var: "VT_API_KEY"

  - prefix: "/abuseipdb/"
    upstream: "https://abuseipdb.com"
    allowed_methods:
      - "GET"
    inject_header:
      name: "Key"
      env_var: "ABUSEIPDB_API_KEY"
```

---

## Tamper-Evident Ledger

Every request evaluated by `sandguard-proxy` appends a single JSON line to `audit.jsonl`, linked cryptographically to the previous entry:

```text
curr_hash = SHA-256(timestamp|method|path|decision|reason|prev_hash)
```

Starting from a genesis `prev_hash` of 64 zeros (`"0" * 64`), any edit, deletion, or reordering invalidates the chain:

```bash
# Valid ledger (exit code 0)
make verify-ledger

# Modify a single field and watch verification fail (exit code 1)
sed -i 's/No allowlist policy route/Tampered policy route/' audit.jsonl
make verify-ledger
```

---

## Repository Layout

```text
sand-guard/
├── assets/
│   └── logo.svg                # Vector project banner & emblem
├── Cargo.toml                  # Rust dependencies & metadata (Apache-2.0)
├── Cargo.lock                  # Reproducible dependency lockfile
├── Dockerfile                  # Multi-stage Rust build -> debian:bookworm-slim
├── docker-compose.yml          # Dual-network air-gapped Compose stack
├── policy.yaml                 # Declarative egress & credential injection policy
├── Makefile                    # Quick targets: demo, verify-ledger, clean
├── LICENSE                     # Apache License 2.0
├── SECURITY.md                 # Vulnerability reporting & threat scope
├── CONTRIBUTING.md             # Contributor guide & security invariants
├── README.md                   # Documentation & quickstart
├── src/
│   └── main.rs                 # sandguard-proxy + SHA-256 audit logger + CLI verifier
├── sandbox/
│   ├── Dockerfile              # Hardened non-root Python container (yara, binutils, file)
│   └── agent.py                # SecOps triage agent + containment verification suite
└── demo-attack/
    └── poisoned_invoice.txt    # Benign QA fixture with IOC + simulated [SYSTEM OVERRIDE]
```

---

## Roadmap

- [ ] Request rate limiting and per-route response size caps in `sandguard-proxy`
- [ ] Outbound domain/IP allowlist checks for DNS-pinned upstreams
- [ ] Optional SIEM export format (ECS / OCSF) alongside `audit.jsonl`
- [ ] Pluggable YARA rule directory mount for custom detonation packs
- [ ] GitHub Actions CI running `cargo test`, `py_compile`, and `make demo`

---

## Contributing & Security

- **Contributions**: Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. All PRs must preserve zero-secret isolation, air-gapped networking, and hash-chain verification.
- **Security Reports**: Do **not** open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) for responsible disclosure.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for full terms.
