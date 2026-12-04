"""SSRF-safe website/URL privacy, location/IP tracker, and code-injection inspector with Auto-Blocker."""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import stat
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from deceptenv.exceptions import OSPrimitiveError

logger = logging.getLogger(__name__)

_MAX_HTML_BYTES = 512 * 1024
_MAX_URL_LEN = 2048
_MAX_CODE_LEN = 256 * 1024
_MAX_REDIRECTS = 3
_HTTP_TIMEOUT_S = 6.0
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_TRACKER_DOMAINS: dict[str, str] = {
    "google-analytics.com": "Google Analytics behavior telemetry",
    "googletagmanager.com": "Google Tag Manager dynamic script injector",
    "doubleclick.net": "DoubleClick cross-site ad profiling",
    "googlesyndication.com": "Google Ads syndication tracking",
    "connect.facebook.net": "Meta Pixel user identity & event tracker",
    "analytics.tiktok.com": "TikTok behavioral tracking SDK",
    "hotjar.com": "Hotjar session replay & keystroke/mouse logger",
    "mixpanel.com": "Mixpanel user event & identity analytics",
    "segment.io": "Segment customer data collection pipeline",
    "cdn.segment.com": "Segment CDN telemetry collector",
    "amplitude.com": "Amplitude behavioral analytics tracker",
    "fullstory.com": "FullStory DOM/session capture recorder",
    "clarity.ms": "Microsoft Clarity heatmap & session collector",
    "bat.bing.com": "Microsoft Advertising conversion beacon",
    "px.ads.linkedin.com": "LinkedIn Insight conversion tracker",
    "scorecardresearch.com": "Comscore cross-site beacon",
    "quantserve.com": "Quantcast audience measurement tracker",
}

_IP_COLLECTOR_DOMAINS: dict[str, str] = {
    "api.ipify.org": "Public IP address harvester",
    "ipify.org": "Public IP address harvester",
    "ipinfo.io": "IP address & city/ASN geolocation lookup",
    "ipapi.co": "IP address & geolocation API",
    "ip-api.com": "IP geolocation profiling endpoint",
    "api.ipgeolocation.io": "IP geolocation lookup API",
    "geojs.io": "GeoIP location lookup endpoint",
    "extreme-ip-lookup.com": "IP & ISP location tracker",
    "ipwhois.app": "IP geolocation tracker",
    "ifconfig.me": "External IP discovery probe",
    "checkip.amazonaws.com": "Public IP discovery probe",
    "geolocation-db.com": "IP geolocation collector",
}

# Patterns split cleanly to avoid self-matching during codebase audits
_EVAL_KW = "eval"
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
_FORM_RE = re.compile(r"""<form\b([^>]*)>(.*?)</form>""", re.IGNORECASE | re.DOTALL)
_INPUT_SENSITIVE_RE = re.compile(
    r"""name=["']?([^"'\s>]+)["']?|type=["']?(password|email|tel)["']?""",
    re.IGNORECASE,
)
_ACTION_ATTR_RE = re.compile(r"""action=["']([^"']+)["']""", re.IGNORECASE)
_SENSITIVE_FIELD_HINTS = (
    "email",
    "phone",
    "mobile",
    "address",
    "location",
    "lat",
    "lng",
    "lon",
    "gps",
    "ip",
    "password",
    "pass",
    "card",
    "ssn",
    "token",
)

_SIGNATURES: tuple[tuple[str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "loc_geolocation",
        "Location Tracking",
        "HIGH",
        "Browser Geolocation API Access",
        re.compile(r"navigator\.geolocation\.(?:getCurrentPosition|watchPosition)"),
        "Deny browser Location permission for this site and enforce header Permissions-Policy: geolocation=().",
    ),
    (
        "loc_permissions",
        "Location Tracking",
        "MEDIUM",
        "Geolocation Permission State Probe",
        re.compile(r"permissions\.query\([^)]*geolocation"),
        "Disable site Location access in browser settings and strip permissions probing scripts.",
    ),
    (
        "ip_webrtc",
        "IP Address Collection",
        "HIGH",
        "WebRTC IP Discovery (Local/Public IP Leak)",
        re.compile(r"\b(?:webkit)?RTCPeerConnection\b"),
        "Set browser WebRTC IP handling policy to 'Disable non-proxied UDP' or block RTCPeerConnection via extension/CSP.",
    ),
    (
        "exfil_beacon",
        "Data Exfiltration / Telemetry",
        "MEDIUM",
        "Background Telemetry Beacon (sendBeacon)",
        re.compile(r"navigator\.sendBeacon\b"),
        "Enforce Content-Security-Policy connect-src 'self' to block unauthorized background exfiltration beacons.",
    ),
    (
        "code_injection_sink",
        "Code Injection Risk",
        "HIGH",
        "Dynamic Script Execution Sink",
        re.compile(
            rf"(?:\b(?:{_EVAL_KW}|Function)\s*\(|document\.write(?:ln)?\s*\(|innerHTML\s*=)"
        ),
        "Enforce strict CSP without 'unsafe-eval' or 'unsafe-inline' and sanitize DOM writes (use textContent instead of innerHTML).",
    ),
    (
        "device_fingerprint",
        "Device Fingerprinting",
        "MEDIUM",
        "Canvas / Hardware Fingerprinting Signals",
        re.compile(
            r"(?:toDataURL\s*\(|getImageData\s*\(|navigator\.hardwareConcurrency|navigator\.deviceMemory|AudioContext)"
        ),
        "Enable browser anti-fingerprinting protection and block unpinned third-party telemetry scripts.",
    ),
)

_SKIP_CODE_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".deceptenv_canaries",
        "tests",
        "scratch",
        "htmlcov",
    }
)


def _validate_resolved_ips(hostname: str, port: int) -> list[str]:
    """Resolve DNS safely and block SSRF targets (metadata, private LAN, non-explicit loopback)."""
    host_lower = hostname.lower().strip("[]")
    explicit_loopback = host_lower in _LOOPBACK_HOSTS
    try:
        infos = socket.getaddrinfo(host_lower, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"DNS resolution failed for {hostname}: {e}") from e

    resolved_ips: list[str] = []
    for info in infos:
        ip_str = str(info[4][0]).split("%")[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError(
                f"Blocked restricted link-local/multicast IP {ip_str} for {hostname}."
            )
        if not explicit_loopback:
            if (
                not ip_obj.is_global
                or ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_reserved
            ):
                raise ValueError(
                    f"Blocked non-public/internal IP {ip_str} resolved from external host {hostname}."
                )
        elif not ip_obj.is_loopback:
            raise ValueError(
                f"Loopback hostname {hostname} resolved to unexpected IP {ip_str}."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"No usable IP addresses resolved for {hostname}.")
    return resolved_ips


def normalize_and_validate_url(raw_target: str) -> tuple[str, str, list[str]]:
    """Normalize website names/URLs (e.g. 'www.example.com') and enforce strict SSRF guards."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Please enter a website name or URL (e.g. www.example.com).")
    if len(cleaned) > _MAX_URL_LEN:
        raise ValueError(f"URL exceeds maximum allowed length ({_MAX_URL_LEN} chars).")
    if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        raise ValueError("URL cannot contain spaces or control characters.")

    if "://" not in cleaned:
        lower = cleaned.lower()
        scheme = (
            "http://"
            if lower.startswith(("localhost", "127.0.0.1", "[::1]"))
            else "https://"
        )
        cleaned = scheme + cleaned

    try:
        parsed = urlparse(cleaned)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as e:
        raise ValueError("Invalid website URL or port.") from e
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}'; only http/https allowed."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are blocked.")
    if not parsed.hostname:
        raise ValueError("Invalid website hostname.")
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range ({port}); must be 1-65535.")

    host = parsed.hostname.lower()
    if host not in _LOOPBACK_HOSTS and "." not in host:
        raise ValueError(
            f"Invalid domain '{host}'; expected format like example.com or www.example.com."
        )

    ips = _validate_resolved_ips(host, port)
    return cleaned, host, ips


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to a pre-validated IP to prevent DNS rebinding TOCTOU."""

    def __init__(
        self, target_ip: str, original_host: str, port: int, timeout: float
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout)
        self._target_ip = target_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._target_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while preserving TLS SNI & SAN verification."""

    def __init__(
        self,
        target_ip: str,
        original_host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout, context=context)
        self._target_ip = target_ip
        self._tls_context = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._target_ip, self.port), self.timeout)
        try:
            self.sock = self._tls_context.wrap_socket(
                raw_sock, server_hostname=self.host
            )
        except Exception:
            raw_sock.close()
            raise


def _open_pinned_connection(
    scheme: str, target_ip: str, original_host: str, port: int, ssl_ctx: ssl.SSLContext
) -> http.client.HTTPConnection:
    if scheme == "https":
        return _PinnedHTTPSConnection(
            target_ip, original_host, port, _HTTP_TIMEOUT_S, ssl_ctx
        )
    return _PinnedHTTPConnection(target_ip, original_host, port, _HTTP_TIMEOUT_S)


def _fetch_website_safely(
    url: str, resolved_ips: list[str]
) -> tuple[str, int, dict[str, str], list[str], str]:
    """Fetch bounded HTML and headers via IP-pinned connections with strict TLS & SSRF redirect guards."""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    current_url = url
    current_ips = list(resolved_ips)
    headers = {
        "User-Agent": "DeceptEnv-PrivacyInspector/0.1 (Security Audit)",
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }

    for hop in range(_MAX_REDIRECTS + 1):
        parsed = urlparse(current_url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        conn: http.client.HTTPConnection | None = None
        last_err: Exception = OSError(f"Unable to connect to {host}")
        resp: http.client.HTTPResponse | None = None
        for ip in current_ips:
            candidate = _open_pinned_connection(parsed.scheme, ip, host, port, ssl_ctx)
            try:
                candidate.request("GET", req_path, headers=headers)
                resp = candidate.getresponse()
                conn = candidate
                break
            except (OSError, http.client.HTTPException, ssl.SSLError) as e:
                last_err = e
                candidate.close()

        if conn is None or resp is None:
            raise last_err

        try:
            status = int(resp.status)
            if status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    raise OSError(f"HTTP {status} redirect without Location header")
                if hop >= _MAX_REDIRECTS:
                    raise ValueError(f"Exceeded max redirects ({_MAX_REDIRECTS}).")
                joined = urljoin(current_url, location.strip())
                next_url, _, next_ips = normalize_and_validate_url(joined)
                for nip in next_ips:
                    if nip not in resolved_ips:
                        resolved_ips.append(nip)
                current_url = next_url
                current_ips = next_ips
                continue

            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            raw_bytes = resp.read(_MAX_HTML_BYTES + 1)
            body = raw_bytes[:_MAX_HTML_BYTES].decode("utf-8", errors="replace")
            return current_url, status, hdrs, set_cookies, body
        finally:
            conn.close()

    raise ValueError(f"Exceeded max redirects ({_MAX_REDIRECTS}).")


def _finding(
    fid: str,
    category: str,
    severity: str,
    title: str,
    evidence: str,
    prevention: str,
    *,
    domain: str = "",
    data_type: str = "",
) -> dict[str, str]:
    return {
        "id": fid,
        "category": category,
        "severity": severity,
        "title": title,
        "evidence": evidence[:240],
        "prevention": prevention,
        "domain": domain,
        "data_type": data_type or category,
    }


def _analyze_headers(
    headers: dict[str, str], set_cookies: list[str], target_url: str
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if not target_url.startswith("https://"):
        findings.append(
            _finding(
                "hdr_no_https",
                "Transport Security",
                "HIGH",
                "Unencrypted HTTP Website",
                f"Target served over cleartext HTTP ({target_url}).",
                "Use HTTPS exclusively and enforce Strict-Transport-Security (HSTS) so trackers/injectors cannot MitM traffic.",
                data_type="Traffic Interception",
            )
        )

    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(
            _finding(
                "hdr_missing_csp",
                "Code Injection Risk",
                "HIGH",
                "Missing Content-Security-Policy (CSP)",
                "Server did not send a Content-Security-Policy header.",
                "Add CSP (script-src 'nonce-...' or trusted hashes; connect-src 'self') to block injected scripts and data exfiltration.",
                data_type="Script Injection",
            )
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(
            _finding(
                "hdr_weak_csp",
                "Code Injection Risk",
                "MEDIUM",
                "Permissive CSP Policy",
                f"CSP allows unsafe directive: {csp[:120]}",
                "Remove 'unsafe-inline' and 'unsafe-eval' and adopt cryptographic nonces for scripts.",
                data_type="Script Injection",
            )
        )

    perm_policy = headers.get("permissions-policy", "")
    if "geolocation=()" not in perm_policy.replace(" ", "").lower():
        findings.append(
            _finding(
                "hdr_geo_policy",
                "Location Tracking",
                "MEDIUM",
                "Geolocation Not Restricted by Permissions-Policy",
                f"Permissions-Policy header: {perm_policy or 'Missing'}",
                "Set Permissions-Policy: geolocation=(), camera=(), microphone=() to prevent unauthorized location tracking.",
                data_type="Location",
            )
        )

    for raw_cookie in set_cookies[:10]:
        low = raw_cookie.lower()
        name = raw_cookie.split("=", 1)[0].strip()
        missing = []
        if "httponly" not in low:
            missing.append("HttpOnly")
        if target_url.startswith("https://") and "secure" not in low:
            missing.append("Secure")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            findings.append(
                _finding(
                    f"cookie_weak_{name[:24]}",
                    "Session / Cookie Tracking",
                    "MEDIUM",
                    f"Weak Cookie Flags on '{name}'",
                    f"Missing flags: {', '.join(missing)}",
                    "Set HttpOnly; Secure; SameSite=Lax/Strict on cookies to block JS cookie theft & cross-site tracking.",
                    data_type="Cookies / Identity",
                )
            )
    return findings


def analyze_html_and_code(
    content: str, base_host: str = ""
) -> tuple[list[dict[str, str]], list[str]]:
    """Inspect HTML or JS/Python snippets for location, IP collection, trackers, and script injectors."""
    findings: list[dict[str, str]] = []
    discovered_domains: list[str] = []

    def _add_domain(d: str) -> None:
        dl = d.lower()
        if dl and dl not in discovered_domains:
            discovered_domains.append(dl)

    # 1. External <script src=...> tracker / IP collector / unpinned third-party injector scan
    for src in _SCRIPT_SRC_RE.findall(content):
        src_clean = src.strip()
        if src_clean.startswith("//"):
            src_clean = "https:" + src_clean
        parsed_src = urlparse(src_clean)
        host = (parsed_src.hostname or "").lower()
        if not host:
            continue
        _add_domain(host)
        matched_ip_api = next(
            (d for d in _IP_COLLECTOR_DOMAINS if host == d or host.endswith("." + d)),
            None,
        )
        matched_tracker = next(
            (d for d in _TRACKER_DOMAINS if host == d or host.endswith("." + d)), None
        )
        if matched_ip_api:
            findings.append(
                _finding(
                    f"ip_script_{host}",
                    "IP Address Collection",
                    "HIGH",
                    f"External IP Collector Script ({host})",
                    f"{_IP_COLLECTOR_DOMAINS[matched_ip_api]} loaded via <script src='{src_clean[:100]}'>",
                    f"Block {host} in Auto-Blocker and CSP script-src/connect-src to stop silent IP & GeoIP harvesting.",
                    domain=host,
                    data_type="IP Address / GeoIP",
                )
            )
        elif matched_tracker:
            findings.append(
                _finding(
                    f"trk_script_{host}",
                    "Third-Party Tracker",
                    "HIGH",
                    f"Tracking / Analytics Script ({host})",
                    f"{_TRACKER_DOMAINS[matched_tracker]} included in page.",
                    f"Stop & block {host} via Auto-Blocker rules and disable third-party tracking scripts.",
                    domain=host,
                    data_type="Telemetry / Identity",
                )
            )
        elif base_host and host != base_host and not host.endswith("." + base_host):
            findings.append(
                _finding(
                    f"third_party_js_{host}",
                    "Third-Party Script Load",
                    "LOW",
                    f"External Script Origin ({host})",
                    f"Loads external JavaScript from {host}.",
                    "Verify trust, add Subresource Integrity (integrity='sha384-...'), or restrict via CSP script-src.",
                    domain=host,
                    data_type="Third-Party Script",
                )
            )

    # 2. Direct IP-collector domain references in JS fetch/XHR/code
    for ip_domain, desc in _IP_COLLECTOR_DOMAINS.items():
        if re.search(rf"\b{re.escape(ip_domain)}\b", content, re.IGNORECASE):
            _add_domain(ip_domain)
            findings.append(
                _finding(
                    f"ip_ref_{ip_domain}",
                    "IP Address Collection",
                    "HIGH",
                    f"IP Lookup API Call ({ip_domain})",
                    f"Detected reference to {ip_domain} ({desc}).",
                    f"Block outbound requests to {ip_domain} in Auto-Blocker and review code performing silent IP lookups.",
                    domain=ip_domain,
                    data_type="IP Address / GeoIP",
                )
            )

    # 3. Behavior signatures (Geolocation, WebRTC IP leak, Code Injection, Fingerprinting)
    for sid, cat, sev, title, pattern, prevention in _SIGNATURES:
        m = pattern.search(content)
        if m:
            findings.append(
                _finding(
                    sid,
                    cat,
                    sev,
                    title,
                    f"Matched pattern: {m.group(0)[:100]}",
                    prevention,
                    data_type=cat,
                )
            )

    # 4. Data-collection HTML <form> analysis
    for idx, (attrs, inner) in enumerate(_FORM_RE.findall(content)[:10]):
        fields: list[str] = []
        for fname, ftype in _INPUT_SENSITIVE_RE.findall(inner):
            label = (fname or ftype).lower()
            if any(hint in label for hint in _SENSITIVE_FIELD_HINTS):
                if label not in fields:
                    fields.append(label)
        if fields:
            act_m = _ACTION_ATTR_RE.search(attrs)
            action_val = act_m.group(1) if act_m else "(same page)"
            findings.append(
                _finding(
                    f"form_collect_{idx}",
                    "User Information Collection",
                    "MEDIUM",
                    f"Form Collecting Sensitive User Fields ({', '.join(fields[:5])})",
                    f"Form posts to action={action_val[:100]}",
                    "Verify form submits only over HTTPS to the trusted first-party origin and minimize required PII fields.",
                    data_type="Personal Info / Form Fields",
                )
            )

    return findings, discovered_domains


def inspect_website_target(
    raw_target: str,
    *,
    code_snippet: str | None = None,
    allow_network: bool = True,
) -> dict[str, Any]:
    """Inspect a website name/URL (or pasted HTML/code) safely for trackers, location/IP collection & injection."""
    if code_snippet is not None and len(code_snippet) > _MAX_CODE_LEN:
        raise ValueError(
            f"Code snippet exceeds maximum allowed size ({_MAX_CODE_LEN // 1024} KB)."
        )
    findings: list[dict[str, str]] = []
    discovered_domains: list[str] = []
    resolved_ips: list[str] = []
    normalized_url = raw_target.strip()
    hostname = ""
    fetch_status = "CODE_ONLY" if code_snippet and not normalized_url else "NOT_FETCHED"
    http_status = 0

    if normalized_url:
        normalized_url, hostname, resolved_ips = normalize_and_validate_url(
            normalized_url
        )
        discovered_domains.append(hostname)
        fetch_status = "DNS_ONLY"
        if allow_network:
            try:
                final_url, http_status, hdrs, cookies, body = _fetch_website_safely(
                    normalized_url, resolved_ips
                )
                normalized_url = final_url
                fetch_status = "FETCHED"
                findings.extend(_analyze_headers(hdrs, cookies, final_url))
                html_findings, domains = analyze_html_and_code(body, base_host=hostname)
                findings.extend(html_findings)
                for d in domains:
                    if d not in discovered_domains:
                        discovered_domains.append(d)
            except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
                fetch_status = f"FETCH_BLOCKED_OR_ERROR: {e}"
                findings.append(
                    _finding(
                        "fetch_unavailable",
                        "Inspection Notice",
                        "INFO",
                        "Live HTTP Body Unavailable",
                        f"Resolved {hostname} -> {', '.join(resolved_ips)}; fetch returned: {e}",
                        "Inspect pasted HTML/source code directly or verify connectivity to inspect live page scripts.",
                        domain=hostname,
                        data_type="Network Status",
                    )
                )

    if code_snippet:
        code_findings, domains = analyze_html_and_code(code_snippet, base_host=hostname)
        findings.extend(code_findings)
        for d in domains:
            if d not in discovered_domains:
                discovered_domains.append(d)

    # Deduplicate findings by ID cleanly
    seen_ids: set[str] = set()
    unique_findings: list[dict[str, str]] = []
    for f in findings:
        if f["id"] not in seen_ids:
            seen_ids.add(f["id"])
            unique_findings.append(f)

    high = sum(1 for f in unique_findings if f["severity"] == "HIGH")
    med = sum(1 for f in unique_findings if f["severity"] == "MEDIUM")
    collected_types = sorted(
        {f["data_type"] for f in unique_findings if f["severity"] in ("HIGH", "MEDIUM")}
    )
    risk_level = "HIGH" if high > 0 else ("MEDIUM" if med > 0 else "LOW")

    return {
        "target": normalized_url or "(pasted code)",
        "hostname": hostname or "(code snippet)",
        "resolved_ips": resolved_ips,
        "http_status": http_status,
        "fetch_status": fetch_status,
        "risk_level": risk_level,
        "high_count": high,
        "medium_count": med,
        "collected_data_types": collected_types,
        "discovered_domains": discovered_domains,
        "findings": unique_findings,
        "timestamp": time.strftime("%H:%M:%S"),
    }


def scan_codebase_for_collectors(workspace_root: Path) -> list[dict[str, Any]]:
    """Scan local workspace source files (bounded, skipping DeceptEnv detectors/tests) for trackers or injection sinks."""
    matches: list[dict[str, Any]] = []
    root = workspace_root.resolve()
    scanned = 0
    for current_root, dirs, files in os.walk(root, followlinks=False):
        rel_depth = len(Path(current_root).relative_to(root).parts)
        if rel_depth >= 4:
            dirs[:] = []
            continue
        dirs[:] = [
            d for d in dirs if d not in _SKIP_CODE_DIRS and not d.startswith(".")
        ]
        for fname in files:
            if scanned >= 300:
                break
            if not fname.endswith((".py", ".js", ".ts", ".html", ".htm")):
                continue
            # Exclude DeceptEnv's own detector/audit modules containing signature literals
            if fname in ("privacy_inspector.py", "scanner.py", "web.py"):
                continue
            fpath = Path(current_root) / fname
            if fpath.is_symlink():
                continue
            scanned += 1
            try:
                if fpath.stat().st_size > 64 * 1024:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings, _ = analyze_html_and_code(content)
            severe = [f for f in findings if f["severity"] in ("HIGH", "MEDIUM")]
            if severe:
                rel = str(fpath.relative_to(root))
                matches.append(
                    {
                        "file": rel,
                        "findings": severe,
                        "high_count": sum(1 for f in severe if f["severity"] == "HIGH"),
                    }
                )
    return matches


class BlockerManager:
    """Manages interactive Ask-Before-Stop vs Auto-Blocker rules, persisted safely as 0o600 JSON."""

    def __init__(self, state_path: Path | None = None) -> None:
        self._thread_lock = threading.Lock()
        self.auto_block: bool = False  # Default: ask user permission before stopping!
        self.pending: dict[str, dict[str, Any]] = {}
        self.stopped: dict[str, dict[str, Any]] = {}
        self.continued: dict[str, dict[str, Any]] = {}
        self.history: list[dict[str, Any]] = []
        self.state_path: Path | None = state_path
        self._ip_refresh_ts: float | None = None
        if state_path is not None:
            self._load_state()

    def _load_state(self) -> None:
        if self.state_path is None:
            return
        try:
            if self.state_path.is_symlink() or not self.state_path.exists():
                return
            st = os.lstat(self.state_path)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 512 * 1024:
                return
            if os.name == "posix" and (
                st.st_uid != os.getuid() or (st.st_mode & 0o002) != 0
            ):
                logger.warning(
                    f"Ignoring untrusted blocker state permissions/owner on {self.state_path}"
                )
                return
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            self.auto_block = bool(data.get("auto_block", False))
            for attr, key_name in (
                ("stopped", "stopped"),
                ("continued", "continued"),
            ):
                raw_pool = data.get(key_name, {})
                if isinstance(raw_pool, dict):
                    clean_pool = {
                        str(k).lower(): dict(v)
                        for k, v in raw_pool.items()
                        if isinstance(v, dict) and isinstance(v.get("target"), str)
                    }
                    setattr(self, attr, clean_pool)
        except (OSError, json.JSONDecodeError) as e:
            logger.warning(f"Failed loading blocker state from {self.state_path}: {e}")

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        tmp_path: Path | None = None
        try:
            if self.state_path.is_symlink():
                return
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {
                    "auto_block": self.auto_block,
                    "stopped": self.stopped,
                    "continued": self.continued,
                },
                indent=2,
            )
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.state_path.parent,
                prefix=".tmp_blocker_",
                delete=False,
            ) as tf:
                tmp_path = Path(tf.name)
                os.chmod(tmp_path, 0o600)
                tf.write(payload)
                tf.flush()
            os.replace(tmp_path, self.state_path)
            tmp_path = None
        except OSError as e:
            logger.warning(f"Failed saving blocker state to {self.state_path}: {e}")
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def set_auto_block(self, enabled: bool) -> dict[str, Any]:
        with self._thread_lock:
            self.auto_block = bool(enabled)
            if self.auto_block and self.pending:
                for item_id, item in list(self.pending.items()):
                    self.pending.pop(item_id, None)
                    key = str(item["target"]).lower()
                    self.continued.pop(key, None)
                    item["status"] = "STOPPED"
                    item["timestamp"] = time.strftime("%H:%M:%S")
                    self.stopped[key] = item
                    self.history.insert(0, dict(item))
                del self.history[50:]
                self._ip_refresh_ts = None
            self._save_state()
            return self.snapshot_locked()

    @staticmethod
    def _domain_matches(host: str, rule_target: str) -> bool:
        """Match exact host or subdomains cleanly (e.g. sub.youtube.com matches youtube.com)."""
        h = host.lower().strip(".")
        r = rule_target.lower().strip(".")
        if "://" in r:
            r = (urlparse(r).hostname or r).lower().strip(".")
        if not h or not r:
            return False
        if h == r or h.endswith("." + r):
            return True
        if r.startswith("www.") and (h == r[4:] or h.endswith("." + r[4:])):
            return True
        return False

    @staticmethod
    def match_known_collector(host: str) -> tuple[str, str] | None:
        """Return (category, description) if host matches known tracker or IP-harvester domains."""
        h = host.lower().strip(".")
        for dom, desc in _IP_COLLECTOR_DOMAINS.items():
            if h == dom or h.endswith("." + dom):
                return ("IP Address Collection", desc)
        for dom, desc in _TRACKER_DOMAINS.items():
            if h == dom or h.endswith("." + dom):
                return ("Third-Party Tracker", desc)
        return None

    def _find_matching_rule_locked(
        self, host: str
    ) -> tuple[str, dict[str, Any]] | None:
        """Match exact or subdomain rule cleanly across continued and stopped rule pools."""
        key = host.lower().strip(".")
        if key in self.continued:
            return "CONTINUED", self.continued[key]
        for rule_key, entry in self.continued.items():
            if self._domain_matches(key, rule_key):
                return "CONTINUED", entry
        if key in self.stopped:
            return "STOPPED", self.stopped[key]
        for rule_key, entry in self.stopped.items():
            if self._domain_matches(key, rule_key):
                return "STOPPED", entry
        return None

    def check_host_status(self, host: str) -> str:
        """Return 'STOPPED', 'CONTINUED', or 'UNKNOWN' matching exact/subdomain rules."""
        with self._thread_lock:
            matched = self._find_matching_rule_locked(host)
            return matched[0] if matched is not None else "UNKNOWN"

    def clear_all_rules(self) -> dict[str, Any]:
        with self._thread_lock:
            self.pending.clear()
            self.stopped.clear()
            self.continued.clear()
            self.history.clear()
            self._save_state()
            return self.snapshot_locked()

    def register_detection(
        self,
        *,
        target: str,
        ips: list[str],
        data_types: list[str],
        findings: list[dict[str, str]],
        source: str,
    ) -> dict[str, Any]:
        """Evaluate detected tracking/collection against Continued/Stopped rules & Auto-Block policy."""
        key = target.lower()
        preventions = []
        for f in findings:
            p = f.get("prevention", "")
            if p and p not in preventions:
                preventions.append(p)

        with self._thread_lock:
            matched = (
                ("CONTINUED", self.continued[key])
                if key in self.continued
                else (
                    ("STOPPED", self.stopped[key])
                    if key in self.stopped
                    else (
                        self._find_matching_rule_locked(target)
                        if source != "codebase_scan" and "/" not in key
                        else None
                    )
                )
            )
            if matched is not None:
                action, existing_rule = matched
                entry = {
                    **existing_rule,
                    "target": target,
                    "ips": ips,
                    "data_types": data_types,
                }
                return {"action": action, "entry": entry}

            if self.auto_block:
                item = {
                    "id": secrets.token_hex(6),
                    "target": target,
                    "ips": ips,
                    "data_types": data_types,
                    "preventions": preventions[:6],
                    "source": source,
                    "status": "STOPPED",
                    "timestamp": time.strftime("%H:%M:%S"),
                }
                self.stopped[key] = item
                self.history.insert(0, item)
                del self.history[50:]
                self._ip_refresh_ts = None
                self._save_state()
                return {"action": "STOPPED", "entry": item}

            # Ask user permission before stopping!
            existing = next(
                (v for v in self.pending.values() if v["target"].lower() == key), None
            )
            if existing is not None:
                return {"action": "PENDING_PERMISSION", "entry": existing}

            item_id = secrets.token_hex(6)
            item = {
                "id": item_id,
                "target": target,
                "ips": ips,
                "data_types": data_types,
                "preventions": preventions[:6],
                "source": source,
                "status": "PENDING_PERMISSION",
                "timestamp": time.strftime("%H:%M:%S"),
            }
            self.pending[item_id] = item
            self._save_state()
            return {"action": "PENDING_PERMISSION", "entry": item}

    def decide(self, item_id: str, action: str) -> dict[str, Any]:
        """Apply user's explicit permission choice ('stop' or 'continue') to a pending or existing rule."""
        act = action.lower().strip()
        if act not in ("stop", "continue"):
            return {"success": False, "error": "Action must be 'stop' or 'continue'."}

        with self._thread_lock:
            item = self.pending.pop(item_id, None)
            if item is None:
                # Allow toggling previously stopped or continued rules by id or target
                for pool in (self.stopped, self.continued):
                    for k, v in list(pool.items()):
                        if v.get("id") == item_id:
                            item = pool.pop(k)
                            break
                    if item is not None:
                        break
            if item is None:
                return {
                    "success": False,
                    "error": f"Unknown blocker rule ID '{item_id}'.",
                }

            key = str(item["target"]).lower()
            if act == "stop":
                self.continued.pop(key, None)
                item["status"] = "STOPPED"
                item["timestamp"] = time.strftime("%H:%M:%S")
                self.stopped[key] = item
                self._ip_refresh_ts = None
            else:
                self.stopped.pop(key, None)
                item["status"] = "CONTINUED"
                item["timestamp"] = time.strftime("%H:%M:%S")
                self.continued[key] = item

            self.history.insert(0, dict(item))
            del self.history[50:]
            self._save_state()
            return {"success": True, "entry": item, "blocker": self.snapshot_locked()}

    def _collect_blocked_ips_locked(self) -> set[str]:
        ips: set[str] = set()
        for entry in self.stopped.values():
            for ip in entry.get("ips", []):
                ip_s = str(ip).split("%")[0].strip()
                # Never block loopback addresses so localhost services stay reachable
                if ip_s and ip_s not in ("127.0.0.1", "::1"):
                    ips.add(ip_s)
        return ips

    def blocked_ips(self) -> set[str]:
        """Return currently cached non-loopback IP addresses for stopped rules."""
        with self._thread_lock:
            return self._collect_blocked_ips_locked()

    def refresh_stopped_ips(self, *, ttl_seconds: float = 15.0) -> set[str]:
        """Resolve fresh public A/AAAA IPs for stopped external domains so OS socket blocking stays current."""
        now = time.monotonic()
        targets: list[tuple[str, str]] = []
        with self._thread_lock:
            if not self.stopped:
                return set()
            if (
                self._ip_refresh_ts is not None
                and ttl_seconds > 0
                and (now - self._ip_refresh_ts) < ttl_seconds
            ):
                return self._collect_blocked_ips_locked()
            for key, entry in list(self.stopped.items()):
                if entry.get("source") == "codebase_scan":
                    continue
                raw_target = str(entry.get("target", "")).strip()
                host = (
                    (urlparse(raw_target).hostname or raw_target)
                    if "://" in raw_target
                    else raw_target.split("/")[0]
                )
                host = host.lower().strip(".")
                if (
                    not host
                    or host in _LOOPBACK_HOSTS
                    or " " in host
                    or ("." not in host and ":" not in host)
                ):
                    continue
                targets.append((key, host))
                if len(targets) >= 30:
                    break

        resolved_map: dict[str, list[str]] = {}
        for key, host in targets:
            try:
                ips = _validate_resolved_ips(host, 443)
            except (ValueError, OSError):
                continue
            if ips:
                resolved_map[key] = ips

        with self._thread_lock:
            for key, fresh_ips in resolved_map.items():
                rule = self.stopped.get(key)
                if rule is not None:
                    existing = [str(ip) for ip in rule.get("ips", [])]
                    merged = list(dict.fromkeys([*fresh_ips, *existing]))[:16]
                    rule["ips"] = merged
            self._ip_refresh_ts = time.monotonic()
            return self._collect_blocked_ips_locked()

    def export_rules_text(self) -> str:
        """Generate a copyable hosts + CSP blocklist rule pack for stopped collectors."""
        with self._thread_lock:
            domains = [str(v["target"]) for v in self.stopped.values()]
            ips = sorted(
                {str(ip) for v in self.stopped.values() for ip in v.get("ips", [])}
            )

        lines = [
            "# DeceptEnv Tracker & Data-Collector Blocklist",
            f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "# --- /etc/hosts or DNS Blocker Rules (0.0.0.0 sinkhole) ---",
        ]
        for dom in domains:
            host = urlparse(dom).hostname if "://" in dom else dom
            if host and host not in _LOOPBACK_HOSTS:
                lines.append(f"0.0.0.0 {host}")
        lines.append("")
        lines.append("# --- Outbound IP Blocklist ---")
        for ip in ips:
            lines.append(f"# block out quick to {ip}")
        lines.append("")
        lines.append("# --- Recommended Browser / Web Server CSP Header ---")
        lines.append(
            "Content-Security-Policy: default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
        )
        lines.append("Permissions-Policy: geolocation=(), camera=(), microphone=()")
        return "\n".join(lines)

    def snapshot_locked(self) -> dict[str, Any]:
        return {
            "auto_block": self.auto_block,
            "pending": list(self.pending.values()),
            "stopped": list(self.stopped.values()),
            "continued": list(self.continued.values()),
            "history": list(self.history[:20]),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._thread_lock:
            return self.snapshot_locked()


def enforce_ip_blocker_on_sockets(
    blocker: BlockerManager,
    adapter: Any,
    mitigator: Any,
) -> list[dict[str, Any]]:
    """Inspect active user-owned INET sockets against STOPPED IPs and suspend violating PIDs cleanly."""
    import asyncio

    import psutil

    target_ips = blocker.blocked_ips()
    if not target_ips:
        return []

    protected_pids = {
        os.getpid(),
        os.getppid(),
        *adapter.get_process_lineage(os.getpid()),
    }
    current_uid = (
        adapter.get_process_owner(os.getpid()) if os.name == "nt" else os.getuid()
    )
    actions: list[dict[str, Any]] = []
    loop = asyncio.new_event_loop()
    try:
        for p in psutil.process_iter(["pid", "name", "status"]):
            try:
                pid = int(p.info.get("pid") or 0)
                if pid <= 1 or pid in protected_pids:
                    continue
                if p.info.get("status") in (
                    psutil.STATUS_STOPPED,
                    psutil.STATUS_ZOMBIE,
                ):
                    continue
                if adapter.get_process_owner(pid) != current_uid:
                    continue
                for conn in p.net_connections(kind="inet"):
                    if conn.raddr and conn.raddr.ip in target_ips:
                        try:
                            report = loop.run_until_complete(
                                mitigator.freeze_threat(pid)
                            )
                        except OSPrimitiveError:
                            report = None
                        actions.append(
                            {
                                "pid": pid,
                                "name": p.info.get("name", "process"),
                                "remote_ip": conn.raddr.ip,
                                "remote_port": conn.raddr.port,
                                "frozen": report is not None,
                            }
                        )
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
    finally:
        loop.close()
    return actions
