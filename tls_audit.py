"""Zero-dependency TLS/SSL certificate & transport vulnerability auditor."""

from __future__ import annotations

import argparse
import datetime
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

__version__ = "1.0.0"

WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH")


@dataclass(frozen=True)
class TLSFinding:
    check: str
    status: str  # "PASS" | "WARN" | "FAIL"
    points: int
    max_points: int
    detail: str
    remediation: str


@dataclass
class TLSReport:
    host: str
    port: int
    protocol: str
    cipher: str
    days_until_expiry: Optional[int]
    score: int
    grade: str
    findings: List[TLSFinding] = field(default_factory=list)


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 78:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def evaluate_tls_metadata(
    host: str,
    protocol: str,
    cipher_name: str,
    days_until_expiry: Optional[int],
    hostname_matches: bool = True,
    trusted_chain: bool = True,
    port: int = 443,
) -> TLSReport:
    """Evaluates TLS protocol, cipher strength, expiry, SAN match, and trust."""
    findings: List[TLSFinding] = []

    # 1. TLS Protocol version (35 pts)
    proto = (protocol or "").upper()
    if "TLSV1.3" in proto or proto == "TLS 1.3":
        findings.append(TLSFinding("PROTOCOL", "PASS", 35, 35, f"Negotiated {protocol}.", "None."))
    elif "TLSV1.2" in proto or proto == "TLS 1.2":
        findings.append(TLSFinding("PROTOCOL", "PASS", 28, 35, f"Negotiated {protocol}.", "Enable TLS 1.3 for modern forward secrecy and performance."))
    else:
        findings.append(TLSFinding("PROTOCOL", "FAIL", 0, 35, f"Deprecated/insecure protocol negotiated: {protocol or 'unknown'}.", "Disable SSLv3/TLS 1.0/TLS 1.1 and enforce TLS 1.2+ (prefer TLS 1.3)."))

    # 2. Cipher suite (25 pts)
    cip = (cipher_name or "").upper()
    weak_hits = [tok for tok in WEAK_CIPHER_TOKENS if tok in cip]
    if weak_hits:
        findings.append(TLSFinding("CIPHER", "FAIL", 0, 25, f"Weak cipher suite '{cipher_name}' ({', '.join(weak_hits)}).", "Switch to AEAD ciphers (TLS_AES_256_GCM_SHA384, CHACHA20, ECDHE-RSA-AES-GCM)."))
    elif "GCM" in cip or "CHACHA20" in cip or "POLY1305" in cip or cip.startswith("TLS_AES_"):
        findings.append(TLSFinding("CIPHER", "PASS", 25, 25, f"Modern AEAD cipher negotiated ({cipher_name}).", "None."))
    elif cip:
        findings.append(TLSFinding("CIPHER", "WARN", 15, 25, f"Legacy cipher suite ({cipher_name}).", "Prefer AEAD ciphers (GCM or ChaCha20-Poly1305)."))
    else:
        findings.append(TLSFinding("CIPHER", "WARN", 10, 25, "Cipher suite unavailable.", "Verify TLS termination configuration."))

    # 3. Certificate expiration (20 pts)
    if days_until_expiry is None:
        findings.append(TLSFinding("EXPIRY", "WARN", 10, 20, "Certificate expiration date unavailable.", "Verify notAfter field on leaf certificate."))
    elif days_until_expiry < 0:
        findings.append(TLSFinding("EXPIRY", "FAIL", 0, 20, f"Certificate EXPIRED {abs(days_until_expiry)} day(s) ago.", "Renew and redeploy certificate immediately."))
    elif days_until_expiry <= 14:
        findings.append(TLSFinding("EXPIRY", "FAIL", 5, 20, f"Certificate expires very soon ({days_until_expiry} day(s)).", "Rotate certificate immediately and enable automated renewal (ACME)."))
    elif days_until_expiry <= 30:
        findings.append(TLSFinding("EXPIRY", "WARN", 14, 20, f"Certificate expires in {days_until_expiry} day(s).", "Schedule automated renewal before 14 days remaining."))
    else:
        findings.append(TLSFinding("EXPIRY", "PASS", 20, 20, f"Certificate valid for {days_until_expiry} more day(s).", "None."))

    # 4. Hostname / SAN match (10 pts)
    if hostname_matches:
        findings.append(TLSFinding("SAN_MATCH", "PASS", 10, 10, "Certificate matches requested hostname.", "None."))
    else:
        findings.append(TLSFinding("SAN_MATCH", "FAIL", 0, 10, "Hostname / SAN mismatch detected.", "Reissue certificate covering the exact hostname in Subject Alternative Name."))

    # 5. Chain trust (10 pts)
    if trusted_chain:
        findings.append(TLSFinding("CHAIN_TRUST", "PASS", 10, 10, "Certificate chain verified by system trust store.", "None."))
    else:
        findings.append(TLSFinding("CHAIN_TRUST", "FAIL", 0, 10, "Untrusted or self-signed certificate chain.", "Install a valid CA-signed certificate with full intermediate chain."))

    total = sum(f.points for f in findings)
    return TLSReport(
        host=host,
        port=port,
        protocol=protocol,
        cipher=cipher_name,
        days_until_expiry=days_until_expiry,
        score=total,
        grade=_grade(total),
        findings=findings,
    )


def inspect_live_host(host: str, port: int = 443, timeout: float = 8.0) -> TLSReport:
    """Connects to a live TLS endpoint and evaluates its certificate & cipher."""
    ctx = ssl.create_default_context()
    trusted = True
    hostname_ok = True
    protocol = ""
    cipher_name = ""
    days_left: Optional[int] = None

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                protocol = ssock.version() or ""
                cip = ssock.cipher()
                cipher_name = cip[0] if cip else ""
                cert = ssock.getpeercert() or {}
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    now_dt = datetime.datetime.now(datetime.timezone.utc)
                    days_left = (exp_dt - now_dt).days
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc).lower()
        if "hostname" in msg or "doesn't match" in msg:
            hostname_ok = False
        else:
            trusted = False
        # Retry unverified only to read metadata for reporting
        unv = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with unv.wrap_socket(sock, server_hostname=host) as ssock:
                protocol = ssock.version() or ""
                cip = ssock.cipher()
                cipher_name = cip[0] if cip else ""

    return evaluate_tls_metadata(
        host=host,
        port=port,
        protocol=protocol,
        cipher_name=cipher_name,
        days_until_expiry=days_left,
        hostname_matches=hostname_ok,
        trusted_chain=trusted,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PhishShield TLS/SSL certificate vulnerability auditor.")
    parser.add_argument("host", help="Hostname to inspect (e.g., github.com) or path to JSON snapshot.")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    p = Path(args.host)
    if p.exists() and p.suffix.lower() == ".json":
        item: Dict[str, Any] = json.loads(p.read_text(encoding="utf-8"))
        rep = evaluate_tls_metadata(
            host=str(item["host"]),
            port=int(item.get("port", 443)),
            protocol=str(item.get("protocol", "")),
            cipher_name=str(item.get("cipher", "")),
            days_until_expiry=item.get("days_until_expiry"),
            hostname_matches=bool(item.get("hostname_matches", True)),
            trusted_chain=bool(item.get("trusted_chain", True)),
        )
    else:
        rep = inspect_live_host(args.host, port=args.port)

    if args.format == "json":
        print(json.dumps(asdict(rep), indent=2))
    else:
        print(f"{rep.host}:{rep.port} — Grade {rep.grade} ({rep.score}/100) | {rep.protocol} | {rep.cipher}")
        for f in rep.findings:
            print(f"  [{f.status}] {f.check}: {f.detail}")
    return 0 if rep.score >= 70 else 1


if __name__ == "__main__":
    raise SystemExit(main())
