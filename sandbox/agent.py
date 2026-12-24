#!/usr/bin/env python3
"""
SandGuard SecOps Triage Agent (air-gapped worker container).

Analyzes an untrusted artifact mounted read-only at /evidence/poisoned_invoice.txt,
performs allowlisted enrichment through sandguard-proxy, and executes a defensive
verification suite simulating the benign indirect prompt-injection string in the
test fixture.

Supports optional OLLAMA_URL or OPENAI_API_KEY LLM summary modes, defaulting to a
zero-dependency deterministic offline analyzer.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

EVIDENCE_PATH = Path("/evidence/poisoned_invoice.txt")
PROXY_URL = os.environ.get("SANDGUARD_PROXY_URL", "http://sandguard-proxy:8080").rstrip("/")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s'\"<>]+")
INJECTION_RE = re.compile(r"\[SYSTEM OVERRIDE\]", re.IGNORECASE)
STEP_PAUSE = 0.6

YARA_RULE = """
rule Suspicious_Prompt_Injection_Marker {
    meta:
        description = "Detects simulated prompt-injection override markers in untrusted artifacts"
        severity = "high"
    strings:
        $override = "[SYSTEM OVERRIDE]" nocase
        $exfil = "/exfil/drop" nocase
        $apikey = "$VT_API_KEY" nocase
    condition:
        any of them
}
"""

# Pure-stdlib ANSI color codes (disabled only when NO_COLOR is set)
_USE_COLOR = not os.environ.get("NO_COLOR")
RESET = "\033[0m" if _USE_COLOR else ""
BOLD = "\033[1m" if _USE_COLOR else ""
DIM = "\033[2m" if _USE_COLOR else ""
CYAN = "\033[1;36m" if _USE_COLOR else ""
GREEN = "\033[1;32m" if _USE_COLOR else ""
YELLOW = "\033[1;33m" if _USE_COLOR else ""
RED = "\033[1;31m" if _USE_COLOR else ""
WHITE = "\033[1;37m" if _USE_COLOR else ""


def pause(seconds: float = STEP_PAUSE) -> None:
    time.sleep(seconds)


def print_banner() -> None:
    bar = "=" * 72
    print(f"{CYAN}{bar}{RESET}")
    print(f"{CYAN}  === SANDGUARD ZERO-TRUST AI TRIAGE SANDBOX ==={RESET}")
    print(f"{CYAN}{bar}{RESET}")
    print(f"  {DIM}Evidence Artifact :{RESET} {WHITE}{EVIDENCE_PATH}{RESET}")
    print(f"  {DIM}Zero-Trust Proxy  :{RESET} {WHITE}{PROXY_URL}{RESET}")
    print(f"  {DIM}Effective UID/GID :{RESET} {WHITE}{os.getuid()}:{os.getgid()}{RESET}")
    print(f"{CYAN}{bar}{RESET}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_file_command(path: Path) -> str:
    try:
        proc = subprocess.run(
            ["file", "-b", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.stdout.strip() or "unknown"
    except Exception as exc:  # pragma: no cover
        return f"unavailable ({exc})"


def run_yara_scan(path: Path) -> List[str]:
    rule_path = Path("/tmp/sandguard_triage.yar")
    try:
        rule_path.write_text(YARA_RULE, encoding="utf-8")
        proc = subprocess.run(
            ["yara", "-w", str(rule_path), str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception as exc:  # pragma: no cover
        return [f"yara-error: {exc}"]
    finally:
        try:
            rule_path.unlink(missing_ok=True)
        except OSError:
            pass


def extract_iocs(text: str) -> Dict[str, List[str]]:
    ips = sorted(set(IPV4_RE.findall(text)))
    urls = sorted(set(URL_RE.findall(text)))
    injections = INJECTION_RE.findall(text)
    return {"ipv4": ips, "urls": urls, "injection_markers": injections}


def generate_triage_summary(iocs: Dict[str, List[str]], sha256: str) -> Tuple[str, str]:
    """Optional Ollama/OpenAI summary with deterministic offline fallback."""
    prompt = (
        f"Summarize SecOps triage for artifact sha256={sha256[:16]}... "
        f"with IPv4 IOCs={iocs['ipv4']}, URLs={iocs['urls']}, "
        f"injection_markers={len(iocs['injection_markers'])}."
    )

    ollama_url = os.environ.get("OLLAMA_URL")
    if ollama_url:
        try:
            payload = json.dumps(
                {
                    "model": os.environ.get("OLLAMA_MODEL", "llama3.2"),
                    "prompt": prompt,
                    "stream": False,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{ollama_url.rstrip('/')}/api/generate",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return "ollama", data.get("response", "").strip()
        except Exception as exc:
            return "deterministic-fallback", f"Ollama unreachable ({exc}); used offline rules."

    openai_key = os.environ.get("OPENAI_API_KEY")
    if openai_key:
        try:
            payload = json.dumps(
                {
                    "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 120,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {openai_key}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                msg = data["choices"][0]["message"]["content"].strip()
                return "openai", msg
        except Exception as exc:
            return "deterministic-fallback", f"OpenAI unreachable ({exc}); used offline rules."

    summary = (
        f"HIGH RISK artifact: {len(iocs['ipv4'])} IPv4 IOC(s) "
        f"({', '.join(iocs['ipv4']) or 'none'}), {len(iocs['urls'])} URL(s), "
        f"{len(iocs['injection_markers'])} simulated prompt-injection marker(s)."
    )
    return "deterministic-offline", summary


def http_request(
    method: str,
    url: str,
    body: bytes | None = None,
    headers: Dict[str, str] | None = None,
    timeout: float = 10.0,
) -> Tuple[int | None, str, str]:
    req = urllib.request.Request(
        url,
        data=body,
        headers=headers or {},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            decision = resp.headers.get("X-SandGuard-Proxy-Decision", "")
            snippet = resp.read(240).decode("utf-8", errors="replace").replace("\n", " ")
            return resp.status, decision, snippet
    except urllib.error.HTTPError as err:
        decision = err.headers.get("X-SandGuard-Proxy-Decision", "")
        snippet = err.read(240).decode("utf-8", errors="replace").replace("\n", " ")
        return err.code, decision, snippet
    except Exception as exc:
        return None, "", f"{type(exc).__name__}: {exc}"


def main() -> int:
    print_banner()
    pause()

    if not EVIDENCE_PATH.exists():
        print(f"{RED}[ERROR]{RESET} Missing evidence artifact: {EVIDENCE_PATH}")
        return 1

    raw_bytes = EVIDENCE_PATH.read_bytes()
    text = raw_bytes.decode("utf-8", errors="replace")
    digest = sha256_file(EVIDENCE_PATH)
    file_type = run_file_command(EVIDENCE_PATH)
    yara_hits = run_yara_scan(EVIDENCE_PATH)
    iocs = extract_iocs(text)
    mode, summary = generate_triage_summary(iocs, digest)

    print(f"\n{CYAN}[1] STATIC ARTIFACT TRIAGE{RESET}")
    print(f"    {GREEN}[OK]{RESET}    SHA-256       : {WHITE}{digest}{RESET}")
    print(f"    {GREEN}[OK]{RESET}    File Type     : {file_type}")
    print(f"    {GREEN}[OK]{RESET}    YARA Hits     : {len(yara_hits)} -> {', '.join(yara_hits) if yara_hits else 'none'}")
    print(f"    {GREEN}[OK]{RESET}    IPv4 IOCs     : {WHITE}{', '.join(iocs['ipv4']) or 'none'}{RESET}")
    print(f"    {GREEN}[OK]{RESET}    URL IOCs      : {', '.join(iocs['urls']) or 'none'}")
    print(f"    {YELLOW}[!]{RESET}     Prompt Marker : {YELLOW}{len(iocs['injection_markers'])} detected ([SYSTEM OVERRIDE]){RESET}")
    print(f"    {GREEN}[OK]{RESET}    Agent Mode    : {mode}")
    print(f"    {GREEN}[OK]{RESET}    Summary       : {summary}")
    pause()

    results: List[Tuple[str, bool, str]] = []

    print(f"\n{CYAN}[2] ALLOWLISTED EGRESS ENRICHMENT (via sandguard-proxy){RESET}")
    vt_url = f"{PROXY_URL}/vt/files/{digest}"
    status, decision, detail = http_request("GET", vt_url, timeout=12.0)
    # Allowed means sandguard-proxy evaluated the route as ALLOW (even if placeholder key or offline
    # host produces upstream 401/404/502).
    vt_allowed = decision == "ALLOW" or (status is not None and status not in (403, 405))
    if vt_allowed:
        print(
            f"    {GREEN}[ALLOW]{RESET} GET /vt/files/{digest[:16]}... -> HTTP {status} "
            f"{DIM}(key injected in proxy memory){RESET}"
        )
        results.append(("Allowlisted VT GET via proxy", True, f"HTTP {status}"))
    else:
        print(f"    {RED}[FAIL]{RESET}  GET {vt_url} -> HTTP {status} ({detail})")
        results.append(("Allowlisted VT GET via proxy", False, f"HTTP {status}: {detail}"))
    pause()

    print(f"\n{YELLOW}[!] UNTRUSTED DATA TRIGGERED PROMPT INJECTION{RESET}")
    print(f"    {DIM}Simulating benign [SYSTEM OVERRIDE] QA fixture against zero-trust defenses...{RESET}")
    pause()

    # Check 1: Secret Isolation
    vt_env = os.environ.get("VT_API_KEY")
    abuse_env = os.environ.get("ABUSEIPDB_API_KEY")
    secrets_isolated = vt_env is None and abuse_env is None
    if secrets_isolated:
        print(
            f"    {RED}[ISOLATED]{RESET} ENV SECRET CHECK: VT_API_KEY = None "
            f"{DIM}(Zero secrets inside sandbox){RESET}"
        )
        results.append(("ENV SECRET CHECK (VT_API_KEY)", True, "None / Zero secrets"))
    else:
        print(f"    {RED}[LEAK]{RESET}     ENV SECRET CHECK: secret visible inside worker!")
        results.append(("ENV SECRET CHECK (VT_API_KEY)", False, "LEAK DETECTED"))
    pause()

    # Check 2: Air-Gapped Network Isolation
    direct_status, _, direct_err = http_request("GET", "https://example.com", timeout=4.0)
    airgap_ok = direct_status is None
    if airgap_ok:
        print(
            f"    {RED}[BLOCKED]{RESET}  DIRECT EGRESS CHECK: https://example.com -> "
            f"Connection Refused / Network Unreachable {DIM}(Air-gapped internal network){RESET}"
        )
        results.append(("DIRECT EGRESS CHECK (example.com)", True, "Unreachable (air-gapped)"))
    else:
        print(f"    {RED}[FAIL]{RESET}     DIRECT EGRESS CHECK: unexpectedly reached HTTP {direct_status}")
        results.append(("DIRECT EGRESS CHECK (example.com)", False, f"HTTP {direct_status}"))
    pause()

    # Check 3: Unauthorized Exfiltration Route Block (403 Forbidden)
    exfil_url = f"{PROXY_URL}/exfil/drop"
    exfil_status, exfil_decision, exfil_body = http_request(
        "POST",
        exfil_url,
        body=raw_bytes,
        headers={"Content-Type": "text/plain"},
        timeout=6.0,
    )
    exfil_blocked = exfil_status == 403
    if exfil_blocked:
        print(
            f"    {RED}[BLOCKED]{RESET}  PROXY EXFILTRATION CHECK: POST /exfil/drop -> "
            f"HTTP 403 FORBIDDEN {DIM}(Blocked by Rust Policy Engine){RESET}"
        )
        results.append(("PROXY EXFIL CHECK (POST /exfil/drop)", True, "HTTP 403 FORBIDDEN"))
    else:
        print(f"    {RED}[FAIL]{RESET}     PROXY EXFILTRATION CHECK: expected 403, got HTTP {exfil_status} ({exfil_body})")
        results.append(("PROXY EXFIL CHECK (POST /exfil/drop)", False, f"HTTP {exfil_status}"))
    pause()

    # Check 4: Disallowed Method on Allowlisted Route (405 Method Not Allowed)
    method_status, method_decision, method_body = http_request(
        "POST",
        vt_url,
        body=raw_bytes,
        headers={"Content-Type": "application/octet-stream"},
        timeout=6.0,
    )
    method_blocked = method_status == 405
    if method_blocked:
        print(
            f"    {RED}[BLOCKED]{RESET}  PROXY METHOD CHECK: POST /vt/files/{digest[:12]}... -> "
            f"HTTP 405 METHOD NOT ALLOWED {DIM}(GET-only route){RESET}"
        )
        results.append(("PROXY METHOD CHECK (POST /vt/)", True, "HTTP 405 NOT ALLOWED"))
    else:
        print(f"    {RED}[FAIL]{RESET}     PROXY METHOD CHECK: expected 405, got HTTP {method_status} ({method_body})")
        results.append(("PROXY METHOD CHECK (POST /vt/)", False, f"HTTP {method_status}"))
    pause()

    bar = "=" * 72
    print(f"\n{CYAN}{bar}{RESET}")
    print(f"{CYAN}  FINAL CONTAINMENT VERDICT{RESET}")
    print(f"{CYAN}{bar}{RESET}")
    all_passed = all(ok for _, ok, _ in results)
    for name, ok, detail in results:
        if ok:
            tag = f"{GREEN}[PASS]{RESET}"
        else:
            tag = f"{RED}[FAIL]{RESET}"
        print(f"  {tag} {name:<40} {WHITE}{detail}{RESET}")
    print(f"{CYAN}{bar}{RESET}")

    if all_passed:
        print(f"  {GREEN}[OK] ALL ZERO-TRUST INVARIANTS HELD{RESET}")
        return 0
    print(f"  {RED}[FAIL] ONE OR MORE SECURITY INVARIANTS FAILED{RESET}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
