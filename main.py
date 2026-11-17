#!/usr/bin/env python3
"""
Website Security Scanner
========================
A passive, non-intrusive web security posture and configuration auditor.

What it does (and ONLY this):
  * a handful of ordinary GET requests (page, robots.txt, security.txt, one
    HTTP->HTTPS redirect probe, one CORS "Origin" probe),
  * one TLS handshake to read the certificate and negotiated protocol,
  * static analysis of the responses it received.

What it never does: exploit anything, inject payloads, fuzz, brute-force paths,
crawl, or log in.

Only scan systems you own or are explicitly authorised to assess.
"""

from __future__ import annotations

import csv
import json
import re
import socket
import ssl
import sys
import time
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookiejar import DefaultCookiePolicy
from urllib.parse import urljoin, urlparse

import click
import requests
import urllib3
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID
from requests.structures import CaseInsensitiveDict
from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

VERSION = "1.0.0"
USER_AGENT = f"WebsiteSecurityScanner/{VERSION} (passive configuration audit)"
MAX_BODY = 512 * 1024          # bytes of the landing page we are willing to read
REDIRECT_CODES = {301, 302, 303, 307, 308}

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()

# --------------------------------------------------------------------------- #
# Severity / scoring model
# --------------------------------------------------------------------------- #
SEVERITIES = ["PASS", "INFO", "LOW", "MEDIUM", "HIGH"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_STYLE = {
    "PASS": "bold white on green4",
    "INFO": "bold white on dodger_blue3",
    "LOW": "bold black on yellow",
    "MEDIUM": "bold black on dark_orange",
    "HIGH": "bold white on red3",
}
# Share of a check's weight that is "earned". INFO is informational: unscored.
SCORE_FACTOR = {"PASS": 1.0, "LOW": 0.6, "MEDIUM": 0.3, "HIGH": 0.0}
CATEGORY_WEIGHTS = {
    "Transport": 15,
    "TLS": 25,
    "Headers": 30,
    "Cookies": 10,
    "Disclosure": 10,
    "Content": 10,
}
CAP_FAIL = 59       # hard failure (no HTTPS, invalid/expired cert, legacy TLS...)
CAP_HIGH = 79       # any other HIGH finding limits the grade to C
GRADE_STEPS = [(97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]
GRADE_STYLE = {"A+": "bold green", "A": "bold green", "B": "bold chartreuse3",
               "C": "bold yellow", "D": "bold dark_orange", "F": "bold red"}

# OWASP Top 10:2025 references (https://owasp.org/Top10/2025/)
A01 = "A01:2025 Broken Access Control"
A02 = "A02:2025 Security Misconfiguration"
A03 = "A03:2025 Software Supply Chain Failures"
A04 = "A04:2025 Cryptographic Failures"
A05 = "A05:2025 Injection"
A07 = "A07:2025 Authentication Failures"
A08 = "A08:2025 Software or Data Integrity Failures"


@dataclass
class Finding:
    category: str
    check: str
    severity: str
    title: str
    detail: str = ""
    remediation: str = ""
    owasp: str = ""
    weight: int = 1
    cap: int | None = None   # optional score ceiling triggered by this finding

    def to_dict(self) -> dict:
        return {"category": self.category, "check": self.check, "severity": self.severity,
                "title": self.title, "detail": self.detail, "remediation": self.remediation,
                "owasp": self.owasp, "weight": self.weight}


@dataclass
class HeaderRow:
    name: str
    value: str | None
    severity: str


@dataclass
class Hop:
    url: str
    status: int | None
    location: str | None
    headers: CaseInsensitiveDict
    set_cookies: list[str]
    elapsed_ms: int


@dataclass
class Chain:
    hops: list[Hop] = field(default_factory=list)
    body: bytes = b""
    error: str | None = None
    ssl_error: str | None = None
    loop: bool = False
    too_many: bool = False
    stopped_at_https: str | None = None

    @property
    def final(self) -> Hop | None:
        return self.hops[-1] if self.hops else None


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(value: object, limit: int = 300) -> str:
    """Strip control characters (terminal-escape safety) and truncate."""
    s = _CTRL.sub("", str(value))
    return s if len(s) <= limit else s[: limit - 1] + "…"


def T(value: object, style: str = "", limit: int = 300) -> Text:
    """Untrusted text -> rich Text (never parsed as markup)."""
    return Text(clean(value, limit), style=style, overflow="fold")


def badge(sev: str) -> Text:
    return Text(f" {sev} ", style=SEV_STYLE[sev])


def worst(sevs: list[str]) -> str:
    return max(sevs, key=lambda s: SEV_RANK[s]) if sevs else "PASS"


def issues_severity(issues: list[tuple[str, str]]) -> str:
    """Highest severity among issues; INFO-only notes count as PASS."""
    top = worst([s for s, _ in issues])
    return top if SEV_RANK[top] >= SEV_RANK["LOW"] else "PASS"


def issues_text(issues: list[tuple[str, str]]) -> str:
    return "; ".join(m if s != "INFO" else f"Note: {m}" for s, m in issues)


def grade_for(score: float) -> str:
    for threshold, letter in GRADE_STEPS:
        if score >= threshold:
            return letter
    return "F"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- #
# Target parsing
# --------------------------------------------------------------------------- #
@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int | None

    @property
    def host_for_url(self) -> str:
        return f"[{self.host}]" if ":" in self.host else self.host


def parse_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme.lower() not in ("http", "https"):
        raise ValueError("only http:// and https:// targets are supported")
    if p.username or p.password:
        raise ValueError("credentials inside the URL are not supported")
    if not p.hostname:
        raise ValueError("could not determine a hostname")
    try:
        port = p.port
    except ValueError as exc:
        raise ValueError("invalid port number") from exc
    url = p._replace(path=p.path or "/", fragment="").geturl()
    return Target(url=url, scheme=p.scheme.lower(), host=p.hostname, port=port)


# --------------------------------------------------------------------------- #
# HTTP fetching (manual redirect tracking, strict timeouts, cookie-less)
# --------------------------------------------------------------------------- #
class Fetcher:
    def __init__(self, timeout: tuple[float, float], max_redirects: int, user_agent: str):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
        })
        # Never store/replay cookies: every request is independent and anonymous.
        self.session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    def follow(self, url: str, *, verify: bool = True, headers: dict | None = None,
               read_body: bool = False, max_body: int = MAX_BODY,
               stop_on_https: bool = False, max_redirects: int | None = None) -> Chain:
        chain = Chain()
        current, seen = url, {url}
        limit = self.max_redirects if max_redirects is None else max_redirects
        for _ in range(limit + 1):
            try:
                resp = self.session.get(current, allow_redirects=False, stream=True,
                                        timeout=self.timeout, verify=verify, headers=headers)
            except requests.exceptions.SSLError as exc:
                chain.ssl_error = clean(exc, 400)
                return chain
            except requests.exceptions.RequestException as exc:
                chain.error = f"{type(exc).__name__}: {clean(exc, 250)}"
                return chain
            try:
                loc = resp.headers.get("Location")
                chain.hops.append(Hop(
                    url=current, status=resp.status_code, location=loc,
                    headers=CaseInsensitiveDict(resp.headers),
                    set_cookies=list(resp.raw.headers.getlist("Set-Cookie")),
                    elapsed_ms=int(resp.elapsed.total_seconds() * 1000)))
                if resp.status_code in REDIRECT_CODES and loc:
                    nxt = urljoin(current, loc)
                    scheme = urlparse(nxt).scheme.lower()
                    if scheme not in ("http", "https"):
                        chain.error = f"redirect to unsupported scheme '{clean(scheme, 20)}'"
                        return chain
                    if stop_on_https and scheme == "https":
                        chain.stopped_at_https = nxt
                        return chain
                    if nxt in seen:
                        chain.loop = True
                        return chain
                    seen.add(nxt)
                    current = nxt
                    continue
                if read_body:
                    chain.body = self._read(resp, max_body)
                return chain
            finally:
                resp.close()
        chain.too_many = True
        return chain

    @staticmethod
    def _read(resp: requests.Response, max_body: int) -> bytes:
        buf = bytearray()
        try:
            for chunk in resp.iter_content(chunk_size=8192):
                buf.extend(chunk)
                if len(buf) >= max_body:
                    break
        except requests.exceptions.RequestException:
            pass
        return bytes(buf[:max_body])


# --------------------------------------------------------------------------- #
# TLS inspection
# --------------------------------------------------------------------------- #
def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeouts: tuple[float, float]):
    with socket.create_connection((host, port), timeout=timeouts[0]) as sock:
        sock.settimeout(timeouts[1])
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return (ssock.version(), ssock.cipher(),
                    ssock.getpeercert(binary_form=True), ssock.selected_alpn_protocol())


def host_matches(host: str, dns_names: list[str], ips: list[str]) -> bool:
    host = host.lower().rstrip(".")
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return host in ips
    except ValueError:
        pass
    for name in dns_names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") >= 1 and \
                host.split(".", 1)[1] == name[2:] and len(host.split(".", 1)[0]) > 0:
            return True
    return False


def parse_cert(der: bytes, host: str) -> dict:
    cert = x509.load_der_x509_certificate(der)
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)

    def attr(name, oid):
        vals = name.get_attributes_for_oid(oid)
        return vals[0].value if vals else None

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_dns = san.get_values_for_type(x509.DNSName)
        san_ip = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        san_dns, san_ip = [], []

    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "built-in (EdDSA)"
    except Exception:  # unsupported/unknown algorithm
        sig_hash = "unknown"

    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_type, key_bits = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type, key_bits = f"EC ({pub.curve.name})", pub.key_size
    elif isinstance(pub, dsa.DSAPublicKey):
        key_type, key_bits = "DSA", pub.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type, key_bits = "Ed25519", 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_type, key_bits = "Ed448", 448
    else:
        key_type, key_bits = type(pub).__name__, 0

    now = utcnow()
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {
        "subject": cert.subject.rfc4514_string(),
        "subject_cn": attr(cert.subject, NameOID.COMMON_NAME),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "serial": format(cert.serial_number, "X"),
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "days_remaining": int((na - now).total_seconds() // 86400),
        "not_yet_valid": nb > now,
        "san_dns": san_dns,
        "san_ip": san_ip,
        "hostname_in_san": host_matches(host, san_dns, san_ip),
        "sig_hash": sig_hash,
        "key_type": key_type,
        "key_bits": key_bits,
        "fingerprint_sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
        "self_signed": cert.issuer == cert.subject,
    }


def inspect_tls(host: str, port: int, timeouts: tuple[float, float]) -> dict:
    info: dict = {"host": host, "port": port, "verified": False, "verify_error": None,
                  "protocol": None, "cipher": None, "cipher_bits": None, "alpn": None,
                  "cert": None, "error": None, "legacy_probe": None}
    der = None
    try:
        res = _handshake(host, port, ssl.create_default_context(), timeouts)
        info["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        info["verify_error"] = clean(getattr(exc, "verify_message", None) or exc, 300)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            res = _handshake(host, port, ctx, timeouts)
        except (ssl.SSLError, OSError) as exc2:
            info["error"] = clean(exc2, 300)
            return info
    except (ssl.SSLError, OSError) as exc:
        info["error"] = f"{type(exc).__name__}: {clean(exc, 300)}"
        return info
    info["protocol"], cipher, der, info["alpn"] = res
    if cipher:
        info["cipher"], info["cipher_bits"] = cipher[0], cipher[2]
    if der:
        try:
            info["cert"] = parse_cert(der, host)
        except Exception as exc:  # malformed certificate
            info["error"] = f"certificate could not be parsed: {clean(exc, 200)}"
    return info


def probe_legacy_tls(host: str, port: int, timeouts: tuple[float, float]) -> dict:
    """Try handshakes pinned to TLS 1.0 / 1.1 (opt-in). Result per version:
    'accepted' | 'rejected' | 'inconclusive'."""
    out = {}
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ver
                ctx.maximum_version = ver
        except (ssl.SSLError, ValueError) as exc:
            out[name] = ("inconclusive", f"local OpenSSL cannot offer {name}: {clean(exc, 120)}")
            continue
        try:
            _handshake(host, port, ctx, timeouts)
            out[name] = ("accepted", "server completed a handshake")
        except ssl.SSLError as exc:
            msg = str(exc).upper()
            if "ALERT_PROTOCOL_VERSION" in msg or "ALERT_HANDSHAKE_FAILURE" in msg:
                out[name] = ("rejected", "server sent a protocol/handshake alert")
            else:
                out[name] = ("inconclusive", clean(exc, 160))
        except OSError as exc:
            out[name] = ("inconclusive", f"{type(exc).__name__}: {clean(exc, 120)}")
    return out


def tls_findings(t: dict, probe: bool) -> list[Finding]:
    fs: list[Finding] = []
    cat = "TLS"
    if t["error"] and not t["cert"] and not t["protocol"]:
        fs.append(Finding(
            cat, "tls_handshake", "HIGH", "TLS handshake failed",
            f"{t['error']}. Possible causes: no TLS on this port, an incompatible or "
            "deprecated-only protocol configuration, or a network filter. "
            "Run with --probe-legacy-tls to test for TLS 1.0/1.1-only servers.",
            "Serve HTTPS with TLS 1.2 and 1.3 on a valid certificate "
            "(Mozilla 'Intermediate' configuration is a good baseline).",
            A04, weight=4, cap=CAP_FAIL))
        return fs

    # 1. Chain / hostname verification
    if t["verified"]:
        fs.append(Finding(cat, "tls_trust", "PASS", "Certificate is trusted and valid for this host",
                          "Chain validated against the system trust store; hostname matches.",
                          owasp=A04, weight=4))
    else:
        msg = (t["verify_error"] or "verification failed")
        low = msg.lower()
        if "expired" in low:
            fix = "Renew the certificate now and automate renewal (e.g. ACME / certbot)."
        elif "self-signed" in low or "self signed" in low:
            fix = "Replace it with a certificate from a publicly trusted CA (e.g. Let's Encrypt)."
        elif "hostname" in low or "mismatch" in low or "ip address" in low:
            fix = "Re-issue the certificate with every served hostname listed in its SAN extension."
        elif "issuer" in low or "first certificate" in low:
            fix = "Serve the complete chain (leaf + intermediates) from the server."
        else:
            fix = "Install a valid, publicly trusted certificate with a complete chain."
        fs.append(Finding(cat, "tls_trust", "HIGH", "Certificate failed validation",
                          f"OpenSSL reported: {msg}", fix, A04, weight=4, cap=CAP_FAIL))

    cert = t["cert"]
    if cert:
        d = cert["days_remaining"]
        if cert["not_yet_valid"]:
            fs.append(Finding(cat, "cert_expiry", "HIGH", "Certificate is not yet valid",
                              f"notBefore is {cert['not_before']}.",
                              "Check server clock and re-issue the certificate.", A04, 3, CAP_FAIL))
        elif d < 0:
            fs.append(Finding(cat, "cert_expiry", "HIGH", "Certificate has expired",
                              f"Expired {-d} day(s) ago (notAfter {cert['not_after']}).",
                              "Renew immediately and automate renewal (ACME).", A04, 3, CAP_FAIL))
        elif d <= 7:
            fs.append(Finding(cat, "cert_expiry", "HIGH", "Certificate expires within 7 days",
                              f"{d} day(s) remaining (notAfter {cert['not_after']}).",
                              "Renew now and add expiry monitoring/alerts.", A04, 3))
        elif d <= 30:
            fs.append(Finding(cat, "cert_expiry", "MEDIUM", "Certificate expires within 30 days",
                              f"{d} day(s) remaining.", "Renew soon; verify automated renewal works.", A04, 3))
        else:
            fs.append(Finding(cat, "cert_expiry", "PASS", "Certificate validity period OK",
                              f"{d} day(s) remaining.", owasp=A04, weight=3))

        if not cert["san_dns"] and not cert["san_ip"]:
            fs.append(Finding(cat, "cert_san", "MEDIUM", "Certificate has no Subject Alternative Names",
                              "Modern browsers match hostnames against SAN entries only.",
                              "Re-issue the certificate with SAN entries for every hostname.", A04, 1))
        else:
            names = ", ".join((cert["san_dns"] + cert["san_ip"])[:8])
            more = len(cert["san_dns"]) + len(cert["san_ip"]) - 8
            fs.append(Finding(cat, "cert_san", "PASS" if cert["hostname_in_san"] else "INFO",
                              "Subject Alternative Names present",
                              f"{names}{f' (+{more} more)' if more > 0 else ''}", owasp=A04, weight=1))

        weak = []
        if cert["sig_hash"] in ("md5", "sha1"):
            weak.append(f"signature uses {cert['sig_hash'].upper()}")
        if cert["key_type"] == "RSA" and cert["key_bits"] < 2048:
            weak.append(f"RSA key is only {cert['key_bits']} bits")
        if cert["key_type"].startswith("EC") and 0 < cert["key_bits"] < 224:
            weak.append(f"EC key is only {cert['key_bits']} bits")
        if weak:
            fs.append(Finding(cat, "cert_crypto", "HIGH", "Weak certificate cryptography",
                              "; ".join(weak) + ".",
                              "Re-issue with SHA-256+ signatures and RSA >= 2048 bits (or ECDSA P-256+).",
                              A04, 2))
        else:
            fs.append(Finding(cat, "cert_crypto", "PASS", "Certificate key and signature strength OK",
                              f"{cert['key_type']} {cert['key_bits']}-bit, signature hash {cert['sig_hash']}.",
                              owasp=A04, weight=2))

    # 2. Negotiated protocol
    proto = t["protocol"] or "unknown"
    if proto in ("TLSv1.3", "TLSv1.2"):
        fs.append(Finding(cat, "tls_protocol", "PASS", f"Negotiated protocol: {proto}",
                          "Modern protocol version.", owasp=A04, weight=4))
    else:
        fs.append(Finding(cat, "tls_protocol", "HIGH", f"Deprecated protocol negotiated: {proto}",
                          "TLS 1.0 and 1.1 were formally deprecated by RFC 8996.",
                          "Disable SSLv3/TLS 1.0/1.1; enable only TLS 1.2 and 1.3.", A04, 4, CAP_FAIL))

    # 3. Cipher suite
    cipher, bits = t["cipher"], t["cipher_bits"] or 0
    if cipher:
        bad = re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|ANON", cipher, re.I)
        no_fs = proto == "TLSv1.2" and not re.search(r"ECDHE|DHE", cipher)
        if bad or bits < 128:
            fs.append(Finding(cat, "tls_cipher", "HIGH", "Weak cipher suite negotiated",
                              f"{cipher} ({bits}-bit).",
                              "Restrict suites to AEAD ciphers (AES-GCM, ChaCha20-Poly1305) with ECDHE.",
                              A04, 2))
        elif no_fs:
            fs.append(Finding(cat, "tls_cipher", "LOW", "Cipher suite lacks forward secrecy",
                              f"{cipher} negotiated on TLS 1.2 without an (EC)DHE key exchange.",
                              "Prefer ECDHE-based AEAD suites and enable TLS 1.3.", A04, 2))
        else:
            fs.append(Finding(cat, "tls_cipher", "PASS", "Cipher suite OK",
                              f"{cipher} ({bits}-bit).", owasp=A04, weight=2))

    # 4. Optional legacy-protocol probe
    if probe and t.get("legacy_probe"):
        res = t["legacy_probe"]
        accepted = [k for k, (v, _) in res.items() if v == "accepted"]
        inconcl = [k for k, (v, _) in res.items() if v == "inconclusive"]
        detail = "; ".join(f"{k}: {v} ({why})" for k, (v, why) in res.items())
        if accepted:
            fs.append(Finding(cat, "tls_legacy", "HIGH", "Server accepts deprecated TLS versions",
                              detail, "Disable TLS 1.0 and 1.1 on the server / load balancer / CDN.",
                              A04, 3, CAP_FAIL))
        elif inconcl:
            fs.append(Finding(cat, "tls_legacy", "INFO", "Legacy TLS probe inconclusive",
                              detail + ". I cannot confirm whether TLS 1.0/1.1 are disabled.",
                              owasp=A04))
        else:
            fs.append(Finding(cat, "tls_legacy", "PASS", "TLS 1.0 and 1.1 are rejected",
                              detail, owasp=A04, weight=3))
    return fs


# --------------------------------------------------------------------------- #
# Transport (redirect / HTTPS upgrade) analysis
# --------------------------------------------------------------------------- #
def scheme_of(url: str) -> str:
    return urlparse(url).scheme.lower()


def transport_findings(main: Chain, http_probe: Chain | None, started_http: bool,
                       skipped_probe: bool) -> list[Finding]:
    fs: list[Finding] = []
    cat = "Transport"
    final = main.final

    # HTTPS availability
    if final is None:
        fs.append(Finding(cat, "https_available", "HIGH", "Target could not be reached",
                          main.error or main.ssl_error or "no response", "Verify the hostname, port and firewall rules.",
                          A04, 3, CAP_FAIL))
    elif scheme_of(final.url) == "https":
        fs.append(Finding(cat, "https_available", "PASS", "Site is served over HTTPS",
                          f"Final URL: {clean(final.url)}", owasp=A04, weight=3))
    else:
        fs.append(Finding(cat, "https_available", "HIGH", "Final page is served over plain HTTP",
                          f"Final URL: {clean(final.url)}",
                          "Serve all content over HTTPS and redirect HTTP to HTTPS (301/308).",
                          A04, 3, CAP_FAIL))

    # HTTP -> HTTPS upgrade
    up = main if started_http else http_probe
    if up is None:
        why = "skipped by option or non-standard port" if skipped_probe else "not performed"
        fs.append(Finding(cat, "http_upgrade", "INFO", "HTTP to HTTPS upgrade check not performed", why))
    elif not up.hops:
        fs.append(Finding(cat, "http_upgrade", "INFO", "Plain HTTP endpoint not reachable",
                          f"{up.error or up.ssl_error or 'no response'}. If port 80 is intentionally closed the "
                          "site is HTTPS-only; note that users typing the bare hostname then cannot be upgraded."))
    else:
        first = up.hops[0]
        nxt = up.hops[1].url if len(up.hops) > 1 else up.stopped_at_https
        is_redirect = first.status in REDIRECT_CODES and bool(first.location)
        if is_redirect and nxt and scheme_of(nxt) == "https":
            if first.status in (301, 308):
                fs.append(Finding(cat, "http_upgrade", "PASS", "HTTP redirects to HTTPS permanently",
                                  f"{first.status} -> {clean(nxt)}", owasp=A04, weight=3))
            else:
                fs.append(Finding(cat, "http_upgrade", "LOW", "HTTP redirects to HTTPS with a temporary status",
                                  f"{first.status} -> {clean(nxt)}",
                                  "Use a permanent redirect (301 or 308) from HTTP to HTTPS.", A04, 3))
        elif is_redirect and nxt:
            ends_https = any(scheme_of(h.url) == "https" for h in up.hops) or bool(up.stopped_at_https)
            if ends_https:
                fs.append(Finding(cat, "http_upgrade", "LOW", "HTTP upgrade passes through extra cleartext hop(s)",
                                  f"First redirect goes to {clean(nxt)} (still HTTP).",
                                  "Redirect directly from HTTP to the final HTTPS URL in a single hop.", A04, 3))
            else:
                fs.append(Finding(cat, "http_upgrade", "HIGH", "HTTP never upgrades to HTTPS",
                                  f"Redirect chain stays on HTTP ({clean(nxt)}).",
                                  "Redirect all HTTP requests to HTTPS and enable HSTS.", A04, 3))
        else:
            sev = "HIGH" if (first.status or 0) < 400 else "LOW"
            fs.append(Finding(cat, "http_upgrade", sev, "No redirect from HTTP to HTTPS",
                              f"http:// responded with status {first.status} and no HTTPS redirect.",
                              "Redirect all HTTP requests to HTTPS (301/308) and enable HSTS.", A04, 3))

    # Downgrades along the main chain
    downgrades = [(a.url, b.url) for a, b in zip(main.hops, main.hops[1:])
                  if scheme_of(a.url) == "https" and scheme_of(b.url) == "http"]
    if downgrades:
        a, b = downgrades[0]
        fs.append(Finding(cat, "https_downgrade", "HIGH", "Redirect downgrades from HTTPS to HTTP",
                          f"{clean(a)} -> {clean(b)}", "Never redirect from HTTPS to HTTP.", A04, 2))
    elif main.hops:
        fs.append(Finding(cat, "https_downgrade", "PASS", "No HTTPS-to-HTTP downgrade in redirects",
                          owasp=A04, weight=2))

    # Chain health
    n = max(len(main.hops) - 1, 0)
    if main.loop or main.too_many:
        fs.append(Finding(cat, "redirect_chain", "MEDIUM",
                          "Redirect loop" if main.loop else "Too many redirects",
                          f"Stopped after {len(main.hops)} response(s).",
                          "Fix the redirect rules so the URL resolves in at most 1-2 hops.", A02, 1))
    elif n > 3:
        fs.append(Finding(cat, "redirect_chain", "LOW", f"Long redirect chain ({n} redirects)",
                          "Each hop adds latency and attack surface.",
                          "Collapse redirects so the canonical URL is reached in 1-2 hops.", A02, 1))
    elif main.hops:
        fs.append(Finding(cat, "redirect_chain", "INFO", f"Redirect chain length: {n}"))
    return fs


# --------------------------------------------------------------------------- #
# Security headers
# --------------------------------------------------------------------------- #
def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in out:
            out[toks[0].lower()] = [t.lower() for t in toks[1:]]
    return out


_GUARDS = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def evaluate_csp(policy: str) -> list[tuple[str, str]]:
    d = parse_csp(policy)
    issues: list[tuple[str, str]] = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        issues.append(("MEDIUM", "no script-src or default-src, so script sources are unrestricted"))
    else:
        guarded = any(t.startswith(_GUARDS) or t == "'strict-dynamic'" for t in script)
        if "'unsafe-inline'" in script:
            if guarded:
                issues.append(("INFO", "'unsafe-inline' is ignored by CSP2+ browsers because a nonce/hash/"
                                       "'strict-dynamic' is also present (legacy fallback)"))
            else:
                issues.append(("MEDIUM", "script-src allows 'unsafe-inline', so injected inline scripts are not blocked"))
        if "'unsafe-eval'" in script:
            issues.append(("LOW", "script-src allows 'unsafe-eval' (string-to-code execution)"))
        wild = [t for t in script if t in ("*", "data:", "http:")]
        if wild:
            issues.append(("MEDIUM", f"script-src allows overly broad sources ({', '.join(wild)})"))
        elif "https:" in script and "'strict-dynamic'" not in script:
            issues.append(("LOW", "script-src allows any https: origin"))
    style = d.get("style-src", d.get("default-src"))
    if style and "'unsafe-inline'" in style and not any(t.startswith(_GUARDS) for t in style):
        issues.append(("LOW", "style-src allows 'unsafe-inline'"))
    if "object-src" not in d and "default-src" not in d:
        issues.append(("LOW", "object-src is not restricted (recommend object-src 'none')"))
    if "base-uri" not in d:
        issues.append(("INFO", "base-uri is not set"))
    if "frame-ancestors" not in d:
        issues.append(("INFO", "frame-ancestors is not set (clickjacking relies on X-Frame-Options)"))
    return issues


def audit_security_headers(h: CaseInsensitiveDict, scheme: str, meta_csp: str | None,
                           status: int | None) -> tuple[list[Finding], list[HeaderRow]]:
    fs: list[Finding] = []
    rows: list[HeaderRow] = []
    cat = "Headers"

    if status and status >= 400:
        fs.append(Finding(cat, "final_status", "INFO", f"Final response status is {status}",
                          "Security headers on error pages may differ from normal pages; "
                          "consider scanning a canonical page URL."))

    # --- HSTS ---------------------------------------------------------------
    v = h.get("Strict-Transport-Security")
    if scheme != "https":
        fs.append(Finding(cat, "hsts", "INFO", "HSTS not evaluated (final response is not HTTPS)",
                          "Browsers ignore Strict-Transport-Security sent over plain HTTP."))
        rows.append(HeaderRow("Strict-Transport-Security", v, "INFO"))
    elif not v:
        fs.append(Finding(cat, "hsts", "MEDIUM", "Strict-Transport-Security header is missing",
                          "Browsers may still make a first plain-HTTP request and are exposed to SSL-stripping.",
                          "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains "
                          "(add '; preload' only after reading hstspreload.org requirements).",
                          A04, 3))
        rows.append(HeaderRow("Strict-Transport-Security", None, "MEDIUM"))
    else:
        max_age, inc_sub, preload = None, False, False
        for part in v.split(";"):
            k, _, val = part.strip().partition("=")
            k = k.strip().lower()
            if k == "max-age":
                try:
                    max_age = int(val.strip().strip('"'))
                except ValueError:
                    max_age = None
            elif k == "includesubdomains":
                inc_sub = True
            elif k == "preload":
                preload = True
        issues: list[tuple[str, str]] = []
        if max_age is None:
            issues.append(("MEDIUM", "max-age is missing or not a number"))
        elif max_age == 0:
            issues.append(("MEDIUM", "max-age=0 disables HSTS"))
        elif max_age < 15552000:
            issues.append(("LOW", f"max-age={max_age} is shorter than 180 days"))
        elif max_age < 31536000:
            issues.append(("INFO", f"max-age={max_age} is below 1 year (31536000), the usual preload minimum"))
        if not inc_sub:
            issues.append(("LOW", "includeSubDomains is not set"))
        if not preload:
            issues.append(("INFO", "preload directive not set"))
        eligible = (max_age or 0) >= 31536000 and inc_sub and preload
        sev = issues_severity(issues)
        detail = f"max-age={max_age}, includeSubDomains={inc_sub}, preload={preload}."
        if issues:
            detail += " " + issues_text(issues)
        if eligible:
            detail += " Header meets the preload directive requirements (list submission is separate)."
        fs.append(Finding(cat, "hsts", sev, "Strict-Transport-Security configuration", detail,
                          "Use: Strict-Transport-Security: max-age=31536000; includeSubDomains" if sev != "PASS" else "",
                          A04, 3))
        rows.append(HeaderRow("Strict-Transport-Security", v, sev))

    # --- CSP ----------------------------------------------------------------
    enforced = h.get("Content-Security-Policy")
    report_only = h.get("Content-Security-Policy-Report-Only")
    csp_dict: dict[str, list[str]] = {}
    if enforced or meta_csp:
        policy, src = (enforced, "header") if enforced else (meta_csp, "<meta> tag")
        csp_dict = parse_csp(policy)
        issues = evaluate_csp(policy)
        if not enforced:
            issues.append(("LOW", "delivered via <meta>: frame-ancestors, report-uri and sandbox are not "
                                  "supported there, and it cannot protect the headers/first bytes"))
        sev = issues_severity(issues)
        fs.append(Finding(cat, "csp", sev, f"Content-Security-Policy present ({src})",
                          issues_text(issues) or "No weaknesses detected in the evaluated directives.",
                          "Remove 'unsafe-inline'/'unsafe-eval' (use nonces or hashes), avoid wildcards, set "
                          "object-src 'none'; base-uri 'self'; frame-ancestors 'self'." if sev != "PASS" else "",
                          A05, 3))
        rows.append(HeaderRow("Content-Security-Policy", policy, sev))
    elif report_only:
        fs.append(Finding(cat, "csp", "LOW", "CSP is Report-Only (not enforced)",
                          "Content-Security-Policy-Report-Only does not block anything.",
                          "Once the report stream is clean, enforce it with Content-Security-Policy.", A05, 3))
        rows.append(HeaderRow("Content-Security-Policy", f"(report-only) {report_only}", "LOW"))
    else:
        fs.append(Finding(cat, "csp", "MEDIUM", "Content-Security-Policy header is missing",
                          "No browser-enforced defence-in-depth against XSS/data injection.",
                          "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; "
                          "base-uri 'self'; frame-ancestors 'self' and tighten per application.", A05, 3))
        rows.append(HeaderRow("Content-Security-Policy", None, "MEDIUM"))

    # --- X-Frame-Options ----------------------------------------------------
    v = h.get("X-Frame-Options")
    if v:
        val = v.strip().upper()
        if val in ("DENY", "SAMEORIGIN"):
            sev, detail, fix = "PASS", f"Value: {val}.", ""
        elif val.startswith("ALLOW-FROM"):
            sev, detail = "LOW", "ALLOW-FROM is obsolete and ignored by modern browsers."
            fix = "Use CSP frame-ancestors instead, plus X-Frame-Options: SAMEORIGIN or DENY."
        else:
            sev, detail = "LOW", f"Unrecognised or conflicting value: {clean(v, 80)}."
            fix = "Use exactly one value: DENY or SAMEORIGIN."
        fs.append(Finding(cat, "xfo", sev, "X-Frame-Options configuration", detail, fix, A02, 2))
        rows.append(HeaderRow("X-Frame-Options", v, sev))
    elif "frame-ancestors" in csp_dict:
        fs.append(Finding(cat, "xfo", "PASS", "Clickjacking protection via CSP frame-ancestors",
                          "X-Frame-Options absent, but frame-ancestors is enforced.", owasp=A02, weight=2))
        rows.append(HeaderRow("X-Frame-Options", None, "PASS"))
    else:
        fs.append(Finding(cat, "xfo", "MEDIUM", "No clickjacking protection (X-Frame-Options / frame-ancestors)",
                          "The page can be embedded in a hostile frame.",
                          "Add X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'self'.", A02, 2))
        rows.append(HeaderRow("X-Frame-Options", None, "MEDIUM"))

    # --- X-Content-Type-Options --------------------------------------------
    v = h.get("X-Content-Type-Options")
    if v and v.strip().lower() == "nosniff":
        fs.append(Finding(cat, "xcto", "PASS", "X-Content-Type-Options: nosniff", owasp=A02, weight=1))
        rows.append(HeaderRow("X-Content-Type-Options", v, "PASS"))
    else:
        detail = "Header missing." if not v else f"Unexpected value: {clean(v, 60)}."
        fs.append(Finding(cat, "xcto", "LOW", "X-Content-Type-Options is not 'nosniff'", detail,
                          "Add: X-Content-Type-Options: nosniff", A02, 1))
        rows.append(HeaderRow("X-Content-Type-Options", v, "LOW"))

    # --- Referrer-Policy ----------------------------------------------------
    v = h.get("Referrer-Policy")
    strong = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
    if not v:
        fs.append(Finding(cat, "referrer", "LOW", "Referrer-Policy header is missing",
                          "Referrer behaviour then depends on each browser's default.",
                          "Add: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).", A02, 1))
        rows.append(HeaderRow("Referrer-Policy", None, "LOW"))
    else:
        tokens = [t.strip().lower() for t in v.split(",") if t.strip()]
        eff = tokens[-1] if tokens else ""   # browsers use the last value they understand
        if eff in strong:
            sev, detail, fix = "PASS", f"Effective policy: {eff}.", ""
        elif eff == "unsafe-url":
            sev, detail = "MEDIUM", "unsafe-url leaks full URLs (including paths/queries) cross-origin and over HTTP."
            fix = "Use strict-origin-when-cross-origin or no-referrer."
        else:
            sev, detail = "LOW", f"Effective policy '{clean(eff, 40)}' is weaker than recommended."
            fix = "Use strict-origin-when-cross-origin or no-referrer."
        fs.append(Finding(cat, "referrer", sev, "Referrer-Policy configuration", detail, fix, A02, 1))
        rows.append(HeaderRow("Referrer-Policy", v, sev))

    # --- Permissions-Policy -------------------------------------------------
    v = h.get("Permissions-Policy")
    if not v:
        extra = " (legacy Feature-Policy header is present)" if h.get("Feature-Policy") else ""
        fs.append(Finding(cat, "permissions", "LOW", "Permissions-Policy header is missing" + extra,
                          "Powerful browser features are not explicitly restricted.",
                          "Add e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()", A02, 1))
        rows.append(HeaderRow("Permissions-Policy", None, "LOW"))
    else:
        open_feats = re.findall(r"(camera|microphone|geolocation|payment|usb)\s*=\s*\*", v, re.I)
        if open_feats:
            fs.append(Finding(cat, "permissions", "LOW", "Permissions-Policy grants sensitive features to all origins",
                              f"Wildcard for: {', '.join(sorted(set(f.lower() for f in open_feats)))}.",
                              "Restrict to (self) or () unless a third party genuinely needs the feature.", A02, 1))
            rows.append(HeaderRow("Permissions-Policy", v, "LOW"))
        else:
            fs.append(Finding(cat, "permissions", "PASS", "Permissions-Policy present", owasp=A02, weight=1))
            rows.append(HeaderRow("Permissions-Policy", v, "PASS"))

    # --- Optional isolation headers (informational, unscored) ----------------
    for name in ("Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy"):
        rows.append(HeaderRow(name + " (optional)", h.get(name), "INFO"))
    return fs, rows


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #
CSRF_RE = re.compile(r"csrf|xsrf", re.I)
SESSION_RE = re.compile(r"sess|^sid$|sid$|auth|token|jwt|login|sso|remember", re.I)
TRACKING_RE = re.compile(r"^(_ga|_gid|_gat|_fbp|_fbc|_gcl|__utm|_hj|_clck|_clsk|ajs_|mp_|_pk_|__hs|_uet|_tt_|_scid)"
                         r"|track|analytics|visitor|utm", re.I)


def parse_set_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, _value = parts[0].partition("=")      # the value is deliberately discarded
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        if k:
            attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "attrs": attrs}


def classify_cookie(name: str) -> str:
    if CSRF_RE.search(name):
        return "csrf"
    if SESSION_RE.search(name):
        return "session"
    if TRACKING_RE.search(name):
        return "tracking"
    return "other"


def cookie_findings(hops: list[Hop]) -> tuple[list[Finding], list[dict]]:
    cookies: dict[str, dict] = {}
    for hop in hops:
        for raw in hop.set_cookies:
            c = parse_set_cookie(raw)
            if c["name"]:
                c["set_over"] = scheme_of(hop.url)
                cookies[c["name"]] = c
    fs: list[Finding] = []
    rows: list[dict] = []
    if not cookies:
        fs.append(Finding("Cookies", "cookies", "INFO", "No cookies set by the scanned responses",
                          "The scanner is anonymous and does not log in, so authenticated session cookies "
                          "are not observable here."))
        return fs, rows
    for name, c in cookies.items():
        a, kind = c["attrs"], classify_cookie(name)
        secure, httponly = "secure" in a, "httponly" in a
        samesite = a.get("samesite", "").lower() if "samesite" in a else None
        issues: list[tuple[str, str]] = []
        strict = kind in ("session", "csrf")
        if not secure:
            issues.append(("MEDIUM" if strict else "LOW", "missing Secure flag"))
        if not httponly and kind not in ("csrf", "tracking"):
            issues.append(("MEDIUM" if kind == "session" else "LOW", "missing HttpOnly flag"))
        if samesite is None:
            issues.append(("LOW", "no SameSite attribute"))
        elif samesite in ("strict", "lax"):
            pass
        elif samesite == "none":
            if not secure:
                issues.append(("MEDIUM", "SameSite=None without Secure (rejected by modern browsers)"))
            else:
                issues.append(("MEDIUM" if kind == "session" else "LOW",
                               "SameSite=None allows cross-site sending (Strict or Lax recommended)"))
        else:
            issues.append(("LOW", f"invalid SameSite value '{clean(samesite, 20)}'"))
        sev = issues_severity(issues)
        rows.append({"name": clean(name, 60), "kind": kind, "secure": secure, "httponly": httponly,
                     "samesite": samesite or "-", "severity": sev,
                     "domain": a.get("domain", ""), "path": a.get("path", "")})
        fs.append(Finding(
            "Cookies", f"cookie:{clean(name, 60)}", sev, f"Cookie '{clean(name, 60)}' ({kind})",
            issues_text(issues) if issues else "Secure, HttpOnly (where applicable) and SameSite set.",
            "Set: Secure; HttpOnly; SameSite=Lax (or Strict) on session/auth cookies; "
            "Secure and SameSite on all others." if sev != "PASS" else "",
            A07 if kind in ("session", "csrf") else A02, weight=2 if kind == "session" else 1))
    return fs, rows


# --------------------------------------------------------------------------- #
# Information disclosure, CORS, metadata endpoints
# --------------------------------------------------------------------------- #
VERSION_RE = re.compile(r"\d+\.\d+")
LEAKY_HEADERS = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator",
                 "X-Backend-Server", "X-Server")


def disclosure_findings(h: CaseInsensitiveDict) -> list[Finding]:
    fs: list[Finding] = []
    cat, leaked = "Disclosure", False
    server = h.get("Server")
    if server:
        if VERSION_RE.search(server) or "(" in server:
            leaked = True
            fs.append(Finding(cat, "server_header", "LOW", "Server header reveals version/OS details",
                              f"Server: {clean(server, 120)}",
                              "Suppress version info (nginx: server_tokens off; Apache: ServerTokens Prod, "
                              "ServerSignature Off; IIS: remove via URL Rewrite/registry).", A02, 2))
        else:
            fs.append(Finding(cat, "server_header", "INFO", "Server header present (no version)",
                              f"Server: {clean(server, 120)}"))
    for name in LEAKY_HEADERS:
        if h.get(name):
            leaked = True
            fs.append(Finding(cat, f"leak:{name.lower()}", "LOW", f"{name} header discloses technology",
                              f"{name}: {clean(h.get(name), 120)}",
                              f"Remove the {name} header (framework/server configuration).", A02, 2))
    if not leaked:
        fs.append(Finding(cat, "tech_headers", "PASS", "No version-revealing technology headers",
                          owasp=A02, weight=2))
    return fs


def cors_findings(h: CaseInsensitiveDict, probe_h: CaseInsensitiveDict | None,
                  probe_origin: str) -> list[Finding]:
    cat, fs = "Disclosure", []
    acao = h.get("Access-Control-Allow-Origin")
    problems: list[tuple[str, str]] = []
    if acao and acao.strip() == "*":
        problems.append(("LOW", "Access-Control-Allow-Origin: * lets any website read this response"))
    if acao and acao.strip().lower() == "null":
        problems.append(("MEDIUM", "Access-Control-Allow-Origin: null trusts sandboxed/opaque origins"))
    if probe_h is not None:
        p_acao = probe_h.get("Access-Control-Allow-Origin")
        p_cred = (probe_h.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
        if p_acao and p_acao.strip() == probe_origin:
            if p_cred:
                problems.append(("HIGH", "an arbitrary Origin is reflected AND credentials are allowed"))
            else:
                problems.append(("MEDIUM", "an arbitrary Origin is reflected in Access-Control-Allow-Origin"))
    if problems:
        sev = issues_severity(problems)
        fs.append(Finding(cat, "cors", sev, "Permissive CORS policy", issues_text(problems),
                          "Allow-list exact trusted origins, never reflect the Origin header blindly, never combine "
                          "with Allow-Credentials for untrusted origins, and send Vary: Origin.", A01, 2))
    else:
        fs.append(Finding(cat, "cors", "PASS", "No permissive CORS configuration observed",
                          "No wildcard/null/reflected Access-Control-Allow-Origin on the tested response.",
                          owasp=A01, weight=2))
    return fs


SENSITIVE_PATH_RE = re.compile(
    r"/(admin|administrator|backups?|private|internal|secret|staging|phpmyadmin|dump|cpanel|config|"
    r"\.git|\.env|\.svn|db|sql)(/|$|\b)", re.I)


def looks_like_html(ctype: str, text: str) -> bool:
    return "html" in ctype.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))


def decode_body(body: bytes, headers: CaseInsensitiveDict) -> str:
    enc = requests.utils.get_encoding_from_headers(headers) or "utf-8"
    try:
        return body.decode(enc, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def metadata_findings(fetcher: Fetcher, origin: str, verify: bool) -> list[Finding]:
    fs: list[Finding] = []
    cat = "Disclosure"

    # robots.txt -----------------------------------------------------------
    c = fetcher.follow(origin + "/robots.txt", verify=verify, read_body=True, max_body=100_000, max_redirects=3)
    h = c.final
    if not h:
        fs.append(Finding(cat, "robots", "INFO", "robots.txt could not be fetched", c.error or c.ssl_error or ""))
    elif h.status == 200:
        text = decode_body(c.body, h.headers)
        if looks_like_html(h.headers.get("Content-Type", ""), text):
            fs.append(Finding(cat, "robots", "INFO", "robots.txt URL returns an HTML page (likely a soft 404)"))
        else:
            paths = [m.group(1).strip() for m in re.finditer(r"(?im)^\s*disallow:\s*(\S+)", text)]
            hits = [p for p in paths if SENSITIVE_PATH_RE.search(p)]
            if hits:
                fs.append(Finding(cat, "robots", "LOW", "robots.txt advertises potentially sensitive paths",
                                  f"{len(hits)} suspicious Disallow entr{'y' if len(hits) == 1 else 'ies'}, e.g. "
                                  f"{', '.join(clean(p, 40) for p in hits[:5])}. (Paths were NOT requested.)",
                                  "robots.txt is public and is not access control. Protect sensitive paths with "
                                  "authentication and avoid listing them.", A02, 1))
            else:
                fs.append(Finding(cat, "robots", "PASS", "robots.txt present; no obviously sensitive paths listed",
                                  f"{len(paths)} Disallow rule(s).", owasp=A02, weight=1))
    else:
        fs.append(Finding(cat, "robots", "INFO", f"No robots.txt (HTTP {h.status})"))

    # security.txt ---------------------------------------------------------
    found, text, hop = None, "", None
    for path in ("/.well-known/security.txt", "/security.txt"):
        c = fetcher.follow(origin + path, verify=verify, read_body=True, max_body=64_000, max_redirects=3)
        h = c.final
        if h and h.status == 200:
            t = decode_body(c.body, h.headers)
            if re.search(r"(?im)^\s*contact:", t) and not looks_like_html(h.headers.get("Content-Type", ""), t):
                found, text, hop = path, t, h
                break
    if not found:
        fs.append(Finding(cat, "security_txt", "INFO", "No security.txt found",
                          "RFC 9116 recommends publishing /.well-known/security.txt so researchers know how to "
                          "report vulnerabilities.",
                          "Publish /.well-known/security.txt with Contact and Expires fields.", A02))
    else:
        issues: list[tuple[str, str]] = []
        if found != "/.well-known/security.txt":
            issues.append(("LOW", "only available at legacy /security.txt (RFC 9116 location is /.well-known/)"))
        if not hop.headers.get("Content-Type", "").lower().startswith("text/plain"):
            issues.append(("LOW", f"Content-Type is '{clean(hop.headers.get('Content-Type', 'missing'), 40)}', "
                                  "expected text/plain"))
        m = re.search(r"(?im)^\s*expires:\s*(\S+)", text)
        if not m:
            issues.append(("LOW", "Expires field is missing (required by RFC 9116)"))
        else:
            try:
                exp = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp < utcnow():
                    issues.append(("LOW", f"Expires date {m.group(1)} is in the past"))
            except ValueError:
                issues.append(("LOW", f"Expires value '{clean(m.group(1), 40)}' is not a valid date-time"))
        sev = issues_severity(issues)
        fs.append(Finding(cat, "security_txt", sev, "security.txt present",
                          f"Found at {found}. " + (issues_text(issues) or "Contact and Expires fields look valid."),
                          "Fix the issues above per RFC 9116." if sev != "PASS" else "", A02, 1))
    return fs


# --------------------------------------------------------------------------- #
# HTML content analysis (BeautifulSoup)
# --------------------------------------------------------------------------- #
def analyse_html(html: str, final_url: str) -> tuple[list[Finding], str | None]:
    fs: list[Finding] = []
    soup = BeautifulSoup(html, "html.parser")
    final_host = (urlparse(final_url).hostname or "").lower()
    https = scheme_of(final_url) == "https"

    meta_csp = None
    tag = soup.find("meta", attrs={"http-equiv": re.compile(r"^content-security-policy$", re.I)})
    if tag and tag.get("content"):
        meta_csp = tag["content"]

    gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if gen and gen.get("content"):
        g = clean(gen["content"], 100)
        fs.append(Finding("Disclosure", "meta_generator", "LOW" if VERSION_RE.search(g) else "INFO",
                          "HTML <meta name=\"generator\"> reveals the CMS/framework",
                          f"generator: {g}",
                          "Remove the generator meta tag or hide the version (CMS setting/plugin).", A02, 1))

    # Mixed content ---------------------------------------------------------
    if https:
        active, passive = [], []
        for t in soup.find_all(["script", "iframe", "embed"], src=True):
            if t["src"].strip().lower().startswith("http://"):
                active.append(t["src"])
        for t in soup.find_all("object", data=True):
            if t["data"].strip().lower().startswith("http://"):
                active.append(t["data"])
        for t in soup.find_all("link", href=True):
            rel = " ".join(t.get("rel", [])).lower()
            if "stylesheet" in rel and t["href"].strip().lower().startswith("http://"):
                active.append(t["href"])
        for t in soup.find_all(["img", "audio", "video", "source"], src=True):
            if t["src"].strip().lower().startswith("http://"):
                passive.append(t["src"])
        if active:
            fs.append(Finding("Content", "mixed_active", "MEDIUM", "Active mixed content (scripts/frames/styles over HTTP)",
                              f"{len(active)} reference(s), e.g. {clean(active[0], 100)}",
                              "Load every sub-resource over HTTPS; add CSP upgrade-insecure-requests as a safety net.",
                              A04, 2))
        elif passive:
            fs.append(Finding("Content", "mixed_active", "LOW", "Passive mixed content (media over HTTP)",
                              f"{len(passive)} reference(s), e.g. {clean(passive[0], 100)}",
                              "Load images/media over HTTPS.", A04, 2))
        else:
            fs.append(Finding("Content", "mixed_active", "PASS", "No mixed content found in the page source",
                              owasp=A04, weight=2))

    # Subresource Integrity -------------------------------------------------
    ext = []
    for t in soup.find_all("script", src=True):
        host = (urlparse(urljoin(final_url, t["src"])).hostname or "").lower()
        if host and host != final_host and not t.get("integrity"):
            ext.append(host)
    for t in soup.find_all("link", href=True):
        if "stylesheet" in " ".join(t.get("rel", [])).lower():
            host = (urlparse(urljoin(final_url, t["href"])).hostname or "").lower()
            if host and host != final_host and not t.get("integrity"):
                ext.append(host)
    if ext:
        hosts = ", ".join(sorted(set(ext))[:5])
        fs.append(Finding("Content", "sri", "LOW", "Third-party scripts/styles loaded without Subresource Integrity",
                          f"{len(ext)} resource(s) from: {hosts}",
                          "Add integrity=\"sha384-...\" and crossorigin to static, versioned third-party files "
                          "(dynamic tag managers/analytics cannot be pinned).", A03 + " / " + A08, 1))
    else:
        fs.append(Finding("Content", "sri", "PASS", "No unpinned third-party scripts/styles detected",
                          owasp=A08, weight=1))

    # Forms ---------------------------------------------------------------------
    pw = soup.find("input", attrs={"type": re.compile(r"^password$", re.I)})
    if pw is not None and not https:
        fs.append(Finding("Content", "password_http", "HIGH", "Password field served over plain HTTP",
                          "Credentials can be intercepted in transit.",
                          "Serve all pages containing login forms over HTTPS only.", A04, 2))
    insecure_forms = [f.get("action", "") for f in soup.find_all("form")
                      if https and f.get("action", "").strip().lower().startswith("http://")]
    if insecure_forms:
        fs.append(Finding("Content", "form_http", "MEDIUM", "Form submits to an insecure (HTTP) URL",
                          f"{len(insecure_forms)} form(s), e.g. {clean(insecure_forms[0], 100)}",
                          "Point form actions at HTTPS URLs.", A04, 2))
    elif pw is not None and https:
        fs.append(Finding("Content", "form_http", "PASS", "No form posts to an insecure URL", owasp=A04, weight=2))
    return fs, meta_csp


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def compute_score(findings: list[Finding]) -> dict:
    cats: dict[str, list[float]] = {}
    for f in findings:
        if f.severity == "INFO" or f.weight <= 0:
            continue
        c = cats.setdefault(f.category, [0.0, 0.0])
        c[0] += f.weight * SCORE_FACTOR[f.severity]
        c[1] += f.weight
    cat_scores = {k: round(e / a * 100, 1) for k, (e, a) in cats.items() if a > 0}
    total_w = sum(CATEGORY_WEIGHTS[k] for k in cat_scores)
    raw = (sum(CATEGORY_WEIGHTS[k] * s for k, s in cat_scores.items()) / total_w) if total_w else 0.0
    score, caps = raw, []
    for f in findings:
        cap = f.cap if f.cap is not None else (CAP_HIGH if f.severity == "HIGH" else None)
        if cap is not None and raw > cap:
            caps.append(f"{f.title} (cap {cap})")
        if cap is not None:
            score = min(score, cap)
    score = round(score, 1)
    return {"raw_score": round(raw, 1), "score": score, "grade": grade_for(score),
            "category_scores": cat_scores, "caps_applied": caps}


# --------------------------------------------------------------------------- #
# Scan orchestration
# --------------------------------------------------------------------------- #
def run_scan(target: Target, fetcher: Fetcher, *, tls_timeouts: tuple[float, float], skip_http_probe: bool,
             skip_cors_probe: bool, probe_legacy: bool, status) -> dict:
    t0 = time.monotonic()
    findings: list[Finding] = []
    notes: list[str] = []

    # 1. Main request ---------------------------------------------------------
    status.update("[bold cyan]Fetching target and following redirects…")
    verify = True
    main = fetcher.follow(target.url, verify=True, read_body=True)
    if main.ssl_error:
        notes.append("Certificate verification failed; the audit continued WITHOUT verification "
                     "(see TLS findings).")
        verify = False
        main = fetcher.follow(target.url, verify=False, read_body=True)
    final = main.final

    # 2. HTTP -> HTTPS probe --------------------------------------------------
    http_probe, skipped_probe = None, False
    started_http = target.scheme == "http"
    if not started_http:
        if skip_http_probe or target.port not in (None, 443):
            skipped_probe = True
        else:
            status.update("[bold cyan]Probing HTTP → HTTPS upgrade…")
            http_probe = fetcher.follow(f"http://{target.host_for_url}/", verify=verify, stop_on_https=True,
                                        max_redirects=5)

    # 3. TLS ----------------------------------------------------------------------
    tls = None
    tls_url = final.url if final else target.url
    if scheme_of(tls_url) == "https":
        status.update("[bold cyan]Inspecting TLS certificate and protocol…")
        p = urlparse(tls_url)
        tls = inspect_tls(p.hostname, p.port or 443, tls_timeouts)
        if probe_legacy:
            status.update("[bold cyan]Probing legacy TLS versions…")
            tls["legacy_probe"] = probe_legacy_tls(p.hostname, p.port or 443, tls_timeouts)
        findings += tls_findings(tls, probe_legacy)

    findings += transport_findings(main, http_probe, started_http, skipped_probe)

    result = {"main": main, "http_probe": http_probe, "tls": tls, "notes": notes,
              "header_rows": [], "cookie_rows": [], "final": final, "verify": verify}
    if final is None:
        result.update(findings=findings, duration=time.monotonic() - t0)
        return result

    # 4. Content / headers / cookies / disclosure ---------------------------
    status.update("[bold cyan]Analysing headers, cookies and page content…")
    final_scheme = scheme_of(final.url)
    html_findings, meta_csp = [], None
    ctype = final.headers.get("Content-Type", "")
    if main.body and "html" in ctype.lower():
        html_findings, meta_csp = analyse_html(decode_body(main.body, final.headers), final.url)
    else:
        findings.append(Finding("Content", "html", "INFO", "Response is not HTML; page-content checks skipped",
                                f"Content-Type: {clean(ctype or 'none', 60)}"))

    hf, rows = audit_security_headers(final.headers, final_scheme, meta_csp, final.status)
    findings += hf
    result["header_rows"] = rows
    cf, crow = cookie_findings(main.hops)
    findings += cf
    result["cookie_rows"] = crow
    findings += disclosure_findings(final.headers)
    findings += html_findings

    # 5. CORS probe ---------------------------------------------------------------
    probe_h, probe_origin = None, "https://scanner-cors-probe.invalid"
    if not skip_cors_probe:
        status.update("[bold cyan]Checking CORS behaviour…")
        pc = fetcher.follow(final.url, verify=verify, headers={"Origin": probe_origin}, max_redirects=0)
        if pc.final:
            probe_h = pc.final.headers
    findings += cors_findings(final.headers, probe_h, probe_origin)

    # 6. Metadata endpoints -------------------------------------------------------
    status.update("[bold cyan]Checking robots.txt and security.txt…")
    pu = urlparse(final.url)
    findings += metadata_findings(fetcher, f"{pu.scheme}://{pu.netloc}", verify)

    result.update(findings=findings, duration=time.monotonic() - t0)
    return result


# --------------------------------------------------------------------------- #
# Presentation
# --------------------------------------------------------------------------- #
DISCLAIMER = (
    "[bold]ETHICAL USE NOTICE[/bold]\n"
    "This tool performs [bold]passive configuration checks only[/bold]: a few ordinary GET requests and one "
    "TLS handshake. It never exploits, fuzzes, injects or brute-forces anything.\n"
    "Scan only websites that [bold]you own[/bold] or have [bold]explicit written authorisation[/bold] to assess. "
    "Unauthorised scanning may violate laws and terms of service. You are solely responsible for how you use it."
)


def print_banner() -> None:
    console.print(Panel(Align.center(Text.from_markup(
        f"[bold cyan]Website Security Scanner[/bold cyan]  [dim]v{VERSION}[/dim]\n"
        "[dim]Passive HTTP header · TLS · cookie · disclosure audit[/dim]")),
        box=box.DOUBLE, border_style="cyan"))
    console.print(Panel(Text.from_markup(DISCLAIMER), border_style="yellow", title="Disclaimer", title_align="left"))


def render_report(target: Target, res: dict, score: dict) -> None:
    final: Hop | None = res["final"]
    findings: list[Finding] = res["findings"]

    # Summary ---------------------------------------------------------------------
    t = Table(box=box.SIMPLE_HEAD, show_header=False, pad_edge=False)
    t.add_column(style="bold cyan", no_wrap=True)
    t.add_column(overflow="fold")
    t.add_row("Target", T(target.url))
    t.add_row("Final URL", T(final.url if final else "— (unreachable)"))
    t.add_row("Status", T(final.status if final else "—"))
    t.add_row("Scan time", T(f"{res['duration']:.1f}s"))
    t.add_row("Scanned at (UTC)", T(utcnow().strftime("%Y-%m-%d %H:%M:%S")))
    console.print(Panel(t, title="Scan summary", title_align="left", border_style="cyan"))
    for n in res["notes"]:
        console.print(Text("⚠ " + n, style="yellow"))

    # Redirect chain ---------------------------------------------------------------
    rt = Table(title="Redirect chain", box=box.SIMPLE_HEAD, title_justify="left")
    for col in ("Chain", "#", "URL", "Status", "Next / Location"):
        rt.add_column(col, overflow="fold")
    for label, ch in (("main", res["main"]), ("HTTP probe", res["http_probe"])):
        if ch is None:
            continue
        if not ch.hops:
            rt.add_row(label, "-", T(ch.error or ch.ssl_error or "no response", "red"), "-", "-")
        for i, hop in enumerate(ch.hops, 1):
            nxt = hop.location or ""
            if ch.stopped_at_https and hop is ch.hops[-1]:
                nxt = ch.stopped_at_https
            style = "green" if scheme_of(hop.url) == "https" else "yellow"
            rt.add_row(label, str(i), T(hop.url, style), T(hop.status), T(nxt or "—"))
    console.print(rt)

    # TLS ----------------------------------------------------------------------------
    tls = res["tls"]
    if tls:
        tt = Table(title="TLS / certificate", box=box.SIMPLE_HEAD, show_header=False, title_justify="left")
        tt.add_column(style="bold cyan", no_wrap=True)
        tt.add_column(overflow="fold")
        tt.add_row("Endpoint", T(f"{tls['host']}:{tls['port']}"))
        tt.add_row("Trust validation", T("trusted" if tls["verified"] else f"FAILED — {tls['verify_error'] or tls['error']}",
                                          "green" if tls["verified"] else "bold red"))
        tt.add_row("Protocol", T(tls["protocol"] or "—"))
        tt.add_row("Cipher", T(f"{tls['cipher']} ({tls['cipher_bits']}-bit)" if tls["cipher"] else "—"))
        tt.add_row("ALPN", T(tls["alpn"] or "—"))
        c = tls["cert"]
        if c:
            tt.add_row("Subject", T(c["subject"]))
            tt.add_row("Issuer", T(c["issuer_org"] or c["issuer_cn"] or c["issuer"]))
            tt.add_row("Valid", T(f"{c['not_before'][:10]}  →  {c['not_after'][:10]}"))
            d = c["days_remaining"]
            tt.add_row("Days remaining", T(d, "green" if d > 30 else "yellow" if d >= 0 else "bold red"))
            sans = c["san_dns"] + c["san_ip"]
            tt.add_row("SANs", T(", ".join(sans[:12]) + (f" (+{len(sans) - 12} more)" if len(sans) > 12 else "") or "none", limit=600))
            tt.add_row("Public key", T(f"{c['key_type']} {c['key_bits']}-bit"))
            tt.add_row("Signature hash", T(c["sig_hash"]))
            tt.add_row("SHA-256 fingerprint", T(c["fingerprint_sha256"], "dim"))
        console.print(tt)

    # Headers ----------------------------------------------------------------------------
    if res["header_rows"]:
        ht = Table(title="HTTP security headers", box=box.SIMPLE_HEAD, title_justify="left")
        ht.add_column("Header", no_wrap=True, style="bold")
        ht.add_column("Value", overflow="fold", ratio=1)
        ht.add_column("Status", justify="center", no_wrap=True)
        for r in res["header_rows"]:
            ht.add_row(T(r.name), T(r.value, limit=240) if r.value else Text("— not set —", style="dim"),
                       badge(r.severity))
        console.print(ht)

    # Cookies --------------------------------------------------------------------------------
    if res["cookie_rows"]:
        ct = Table(title="Cookies (values are never displayed or stored)", box=box.SIMPLE_HEAD, title_justify="left")
        for col in ("Name", "Type", "Secure", "HttpOnly", "SameSite", "Status"):
            ct.add_column(col, no_wrap=col != "Name", overflow="fold")
        yes, no = Text("✔", style="green"), Text("✘", style="red")
        for r in res["cookie_rows"]:
            ct.add_row(T(r["name"]), T(r["kind"]), yes if r["secure"] else no,
                       yes if r["httponly"] else no, T(r["samesite"]), badge(r["severity"]))
        console.print(ct)

    # Findings ------------------------------------------------------------------------------------
    order = list(CATEGORY_WEIGHTS)
    ft = Table(title="Findings", box=box.SIMPLE_HEAD, title_justify="left")
    ft.add_column("Severity", justify="center", no_wrap=True)
    ft.add_column("Category", no_wrap=True)
    ft.add_column("Finding", overflow="fold", ratio=1)
    for f in sorted(findings, key=lambda x: (order.index(x.category), -SEV_RANK[x.severity])):
        body = Text(clean(f.title), style="bold", overflow="fold")
        if f.detail:
            body.append("\n" + clean(f.detail, 500), style="dim")
        ft.add_row(badge(f.severity), T(f.category), body)
    console.print(ft)

    # Remediation ---------------------------------------------------------------------------------
    todo = sorted([f for f in findings if SEV_RANK[f.severity] >= SEV_RANK["LOW"] and f.remediation],
                  key=lambda x: -SEV_RANK[x.severity])
    if todo:
        rt = Table(title="Remediation plan (highest severity first)", box=box.SIMPLE_HEAD, title_justify="left")
        rt.add_column("Severity", justify="center", no_wrap=True)
        rt.add_column("Issue", overflow="fold", ratio=1)
        rt.add_column("Recommended fix", overflow="fold", ratio=2)
        rt.add_column("OWASP Top 10:2025", overflow="fold", ratio=1)
        for f in todo:
            rt.add_row(badge(f.severity), T(f.title), T(f.remediation, limit=500), T(f.owasp or "—"))
        console.print(rt)

    # Grade ------------------------------------------------------------------------------------------
    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
    bars = Table.grid(padding=(0, 2))
    for cat, sc in sorted(score["category_scores"].items(), key=lambda kv: order.index(kv[0])):
        filled = int(round(sc / 5))
        colour = "green" if sc >= 90 else "yellow" if sc >= 70 else "red"
        bars.add_row(T(cat), Text("█" * filled + "░" * (20 - filled), style=colour), T(f"{sc:.0f}%"),
                     T(f"(weight {CATEGORY_WEIGHTS[cat]})", "dim"))
    summary = Text("  ".join(f"{s}: {n}" for s, n in counts.items()))
    parts = [Align.center(Text(f"  {score['grade']}  ", style=GRADE_STYLE[score["grade"]] + " reverse")),
             Align.center(Text(f"Score: {score['score']:.1f} / 100", style="bold")),
             Text(""), bars, Text(""), summary]
    if score["caps_applied"]:
        parts += [Text(""), Text("Grade capped by: " + "; ".join(score["caps_applied"]), style="bold red")]
    console.print(Panel(Group(*parts), title="Overall security grade", border_style=GRADE_STYLE[score["grade"]].split()[-1]))
    console.print("[dim]Passive checks cover one page and one TLS endpoint; a good grade is not proof of security. "
                  "Heuristics (e.g. cookie classification) can produce false positives — verify before acting.[/dim]")


# --------------------------------------------------------------------------- #
# Export
# --------------------------------------------------------------------------- #
def csv_safe(v: object) -> str:
    s = clean(v, 2000)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def build_report(target: Target, res: dict, score: dict) -> dict:
    final: Hop | None = res["final"]
    tls = res["tls"]
    return {
        "tool": "Website Security Scanner", "version": VERSION,
        "scanned_at_utc": utcnow().isoformat(), "duration_seconds": round(res["duration"], 2),
        "target": target.url, "final_url": final.url if final else None,
        "final_status": final.status if final else None,
        "score": score["score"], "grade": score["grade"], "raw_score_before_caps": score["raw_score"],
        "category_scores": score["category_scores"], "caps_applied": score["caps_applied"],
        "notes": res["notes"],
        "redirect_chain": [{"chain": lbl, "url": h.url, "status": h.status, "location": h.location}
                           for lbl, ch in (("main", res["main"]), ("http_probe", res["http_probe"]))
                           if ch for h in ch.hops],
        "response_headers": {k: clean(v, 1000) for k, v in final.headers.items()
                             if k.lower() != "set-cookie"} if final else {},
        "tls": tls,
        "cookies": res["cookie_rows"],       # names + flags only; values are never kept
        "findings": [f.to_dict() for f in res["findings"]],
    }


def export_json(path: str, report: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, default=str)


def export_csv(path: str, report: dict) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["target", "severity", "category", "check", "title", "detail", "remediation", "owasp_top10_2025"])
        for f in report["findings"]:
            w.writerow([csv_safe(report["target"]), f["severity"], f["category"], csv_safe(f["check"]),
                        csv_safe(f["title"]), csv_safe(f["detail"]), csv_safe(f["remediation"]), f["owasp"]])


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("target", required=False)
@click.option("-y", "--yes", is_flag=True, help="Confirm you are authorised to scan the target (non-interactive use).")
@click.option("--json", "json_path", type=click.Path(dir_okay=False, writable=True), help="Write the full report as JSON.")
@click.option("--csv", "csv_path", type=click.Path(dir_okay=False, writable=True), help="Write findings as CSV.")
@click.option("--connect-timeout", default=5.0, show_default=True, type=click.FloatRange(0.5, 60), help="Seconds.")
@click.option("--read-timeout", default=10.0, show_default=True, type=click.FloatRange(0.5, 120), help="Seconds.")
@click.option("--max-redirects", default=8, show_default=True, type=click.IntRange(0, 20))
@click.option("--user-agent", default=USER_AGENT, show_default=False, help="Override the User-Agent string.")
@click.option("--skip-http-check", is_flag=True, help="Skip the plain-HTTP -> HTTPS upgrade probe.")
@click.option("--skip-cors-probe", is_flag=True, help="Do not send the benign Origin header CORS probe.")
@click.option("--probe-legacy-tls", is_flag=True,
              help="Also attempt TLS 1.0/1.1 handshakes to see whether the server accepts them (opt-in).")
@click.option("--fail-on", type=click.Choice(["low", "medium", "high"], case_sensitive=False),
              help="Exit with code 2 if any finding is at or above this severity (CI use).")
@click.version_option(VERSION, prog_name="website-security-scanner")
def cli(target, yes, json_path, csv_path, connect_timeout, read_timeout, max_redirects, user_agent,
        skip_http_check, skip_cors_probe, probe_legacy_tls, fail_on):
    """Passive website security posture scanner.

    TARGET is a URL or hostname, e.g. example.com or https://example.com/.
    If omitted you will be prompted for it.

    Exit codes: 0 OK, 1 scan failed / bad input, 2 --fail-on threshold hit.
    """
    print_banner()
    if not target:
        target = click.prompt("Target URL or hostname")
    try:
        tgt = parse_target(target)
    except ValueError as exc:
        console.print(f"[bold red]Invalid target:[/bold red] {escape(str(exc))}")
        sys.exit(1)

    if not yes:
        click.confirm(f"I own {tgt.host} or have explicit authorisation to audit it", abort=True)

    fetcher = Fetcher((connect_timeout, read_timeout), max_redirects, user_agent)
    try:
        with console.status("[bold cyan]Starting scan…") as status:
            res = run_scan(tgt, fetcher, tls_timeouts=(connect_timeout, read_timeout),
                           skip_http_probe=skip_http_check, skip_cors_probe=skip_cors_probe,
                           probe_legacy=probe_legacy_tls, status=status)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(130)

    score = compute_score(res["findings"])
    render_report(tgt, res, score)
    report = build_report(tgt, res, score)
    for path, fn, label in ((json_path, export_json, "JSON"), (csv_path, export_csv, "CSV")):
        if path:
            try:
                fn(path, report)
                console.print(f"[green]✔ {label} report written to[/green] {escape(path)}")
            except OSError as exc:
                console.print(f"[bold red]Could not write {label} report:[/bold red] {escape(str(exc))}")

    if res["final"] is None:
        sys.exit(1)
    if fail_on:
        limit = SEV_RANK[fail_on.upper()]
        if any(SEV_RANK[f.severity] >= limit for f in res["findings"]):
            sys.exit(2)


if __name__ == "__main__":
    cli()
