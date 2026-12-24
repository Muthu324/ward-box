# Security Policy

`sand-guard` is a security-focused detonation and triage sandbox designed around zero-trust network isolation, in-memory credential injection, and tamper-evident forensic logging. We take security vulnerabilities seriously and appreciate responsible disclosure.

## Supported Versions

Because `sand-guard` is currently in its open-source MVP stage, security fixes are applied to the latest commit on the default branch.

| Version | Supported |
| --- | --- |
| `0.1.x` (latest `main`) | Yes |
| Older snapshots | No |

## Threat Scope & What Counts as a Vulnerability

We are especially interested in reports involving:

- **Sandbox escape or network-isolation bypass**: Any way for `sandguard-worker` to reach external hosts without passing through `sandguard-proxy` under the default `docker-compose.yml` configuration.
- **Credential exposure**: Any leak of `VT_API_KEY`, `ABUSEIPDB_API_KEY`, or other injected headers into `sandguard-worker`, HTTP responses, error messages, container logs, or `audit.jsonl`.
- **Proxy policy bypass**: Path traversal, URL parsing discrepancies, method confusion, header smuggling, open-redirect abuse, or SSRF bypassing `policy.yaml`.
- **Audit ledger forgery or silent corruption**: Ways to modify, truncate, reorder, or inject entries into `audit.jsonl` without causing `--verify-ledger` to exit with code `1`.
- **Supply-chain or dependency issues**: High-severity CVEs in Rust crates (`Cargo.lock`) or container base images.

### Out of Scope

- Findings inside `demo-attack/poisoned_invoice.txt` (it intentionally contains a benign, simulated `[SYSTEM OVERRIDE]` indirect prompt-injection QA fixture).
- Issues caused solely by modifying `docker-compose.yml` to pass API keys or external networks directly into `sandguard-worker`.
- Upstream API errors (`401`/`404`) when running with default placeholder credentials.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Instead, use one of the following private channels:

1. **GitHub Private Vulnerability Reporting** (preferred): Navigate to the repository's **Security** tab and select **Report a vulnerability**.
2. **Maintainer Email**: [muthurajp00@gmail.com](mailto:muthurajp00@gmail.com)

Please include in your report:

- A clear description of the vulnerability and its security impact.
- Step-by-step reproduction instructions or a minimal proof of concept.
- Affected files, commit SHA, Docker version, and OS/kernel details.
- Any suggested remediation, if known.

## Response Targets

- **Acknowledgment**: Within 48 hours of receipt.
- **Initial triage & severity assessment**: Within 5 business days.
- **Fix & coordinated disclosure**: As quickly as practical based on severity; credit will be given to reporters who request it.

## Hardening Recommendations for Operators

- Never mount real production credentials directly into `sandguard-worker`.
- Keep `sandguard-proxy` redirect following disabled (`redirect::Policy::none()`).
- Run `make verify-ledger` and ship `audit.jsonl` snapshots to append-only off-host storage for production incident response.
- Replace placeholder API keys via a protected `.env` file (never commit real secrets to Git).
- Pin container base image digests (`@sha256:...`) when deploying to regulated environments.
