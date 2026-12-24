# Contributing to sand-guard

Thank you for your interest in improving `sand-guard`! Contributions that strengthen sandbox isolation, expand declarative policy capabilities, add forensic tooling, or improve documentation are very welcome.

## Code of Conduct

Be respectful, constructive, and focused on engineering quality and defensive security. Do not submit malicious payloads, live malware, real credentials, or exploit code intended for offensive use.

## Development Setup

### Prerequisites

- **Docker Engine** with Docker Compose (`docker compose` v2 or `docker-compose` v1)
- **Rust toolchain** (stable, edition 2021 — needed only for local `cargo check` / `cargo test`)
- **Python 3.12+** (optional, for quick local syntax checks on `sandbox/agent.py`)
- **GNU Make**

### Quick Verification Loop

```bash
# 1. Fork and clone the repository
git clone https://github.com/<your-username>/sand-guard.git
cd sand-guard

# 2. Run Rust unit tests locally
cargo test

# 3. Validate Python syntax
python3 -m py_compile sandbox/agent.py

# 4. Run the full end-to-end containerized demo + ledger check
make demo

# 5. Clean up containers, networks, and temporary audit logs
make clean
```

## Security-First Guidelines

Because `sand-guard` is a security boundary project, every pull request must preserve these core invariants:

1. **Zero secrets in `sandguard-worker`**: Never pass API keys, tokens, or host credentials into `sandguard-worker`'s environment or volume mounts.
2. **Strict network air-gap**: `sandguard-worker` must remain attached exclusively to `sandbox_internal` (`internal: true`).
3. **Default-deny egress**: Any new proxy route must be declared explicitly in `policy.yaml` with minimal `allowed_methods`.
4. **No secret logging**: Never print, trace, return, or audit injected credential header values.
5. **Immutable audit trail**: Policy decisions must continue to flow through the `Mutex`-protected SHA-256 hash chain in `src/main.rs` and pass `--verify-ledger`.
6. **Benign test fixtures only**: All files under `demo-attack/` must be harmless, clearly labeled simulated QA artifacts (no live exploits or executable malware).

## Making Changes

1. Create a focused feature branch:
   ```bash
   git checkout -b feat/short-description
   ```
2. Keep changes minimal and well-scoped. Avoid mixing unrelated refactors with behavioral changes.
3. Add or update unit tests in `src/main.rs` (`#[cfg(test)] mod tests`) for any proxy, policy, or ledger logic changes.
4. Update `README.md` or `policy.yaml` comments if you change configuration options, CLI flags, or architecture.
5. Confirm `cargo test` and `make demo` succeed cleanly with zero warnings or regressions.

## Pull Request Checklist

- [ ] `cargo test` passes with no new warnings.
- [ ] `python3 -m py_compile sandbox/agent.py` passes (if Python files changed).
- [ ] `make demo` exits with code `0` and all containment assertions print `PASS`.
- [ ] `make verify-ledger` reports `VALID` (exit code `0`).
- [ ] No API keys, real malware samples, or generated `audit.jsonl` / `target/` artifacts are committed.
- [ ] Changes adhere to the Apache License 2.0.

## Reporting Bugs & Suggesting Features

- **General bugs & feature requests**: Open an issue with reproduction steps, expected vs. actual behavior, and Docker/OS versions.
- **Security vulnerabilities**: Do **not** open a public issue. Follow [SECURITY.md](SECURITY.md) for responsible disclosure.

## License

By contributing to `sand-guard`, you agree that your contributions will be licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for full details.
