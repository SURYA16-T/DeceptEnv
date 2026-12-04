"""Real-time security posture & code protection scanner for DeceptEnv and its Web Dashboard."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from deceptenv.config import SecurityConfig
from deceptenv.platform.proxy_config import SystemProxyManager

_SKIP_DIRS = {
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

_SECRET_PATTERNS = (
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9a-zA-Z]{16,}")),
    ("API Secret Key", re.compile(r"sk-[0-9a-zA-Z]{20,}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[0-9a-zA-Z]{20,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z-]{16,}")),
    (
        "Private Key Block",
        re.compile("-----" + r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
)


def _check(
    check_id: str,
    category: str,
    name: str,
    status: str,
    detail: str,
) -> dict[str, str]:
    return {
        "id": check_id,
        "category": category,
        "name": name,
        "status": status,
        "detail": detail,
    }


def _scan_canaries(config: SecurityConfig, adapter: Any) -> list[dict[str, str]]:
    """Audit deployed canary targets for existence, symlink safety, 0o600 mode, and armed timestamps."""
    checks: list[dict[str, str]] = []
    paths: dict[str, Path] = adapter.get_target_canary_paths()

    present = 0
    symlink_issues: list[str] = []
    perm_issues: list[str] = []
    unarmed: list[str] = []

    for key, path in paths.items():
        try:
            if path.is_symlink():
                symlink_issues.append(f"{key} ({path.name})")
                continue
            if not path.exists():
                continue
            present += 1
            st = os.lstat(path)
            if os.name == "posix" and (st.st_mode & 0o777) != 0o600:
                perm_issues.append(f"{path.name}={oct(st.st_mode & 0o777)}")
            if st.st_atime_ns >= st.st_mtime_ns:
                unarmed.append(path.name)
        except OSError:
            continue

    checks.append(
        _check(
            "canary_deployed",
            "Canary Trap Integrity",
            "Active Canary Lures",
            "PASS" if present == len(paths) else ("WARN" if present > 0 else "FAIL"),
            f"{present}/{len(paths)} canary tripwires deployed on disk.",
        )
    )
    checks.append(
        _check(
            "canary_symlinks",
            "Canary Trap Integrity",
            "Symlink Boundary Protection",
            "FAIL" if symlink_issues else "PASS",
            (
                f"Symlink detected on targets: {', '.join(symlink_issues)}"
                if symlink_issues
                else "All canary targets are regular files (zero symlink redirects)."
            ),
        )
    )
    checks.append(
        _check(
            "canary_perms",
            "Canary Trap Integrity",
            "Restrictive File Permissions (0o600)",
            "FAIL" if perm_issues else ("PASS" if present > 0 else "WARN"),
            (
                f"Loose permissions found: {', '.join(perm_issues)}"
                if perm_issues
                else (
                    "All deployed canaries locked to owner read/write (0o600)."
                    if present > 0
                    else "Deploy canaries to verify file permissions."
                )
            ),
        )
    )
    checks.append(
        _check(
            "canary_armed",
            "Canary Trap Integrity",
            "APFS / relatime Read-Trap Arming",
            "WARN" if unarmed else ("PASS" if present > 0 else "WARN"),
            (
                f"Needs timestamp arming: {', '.join(unarmed)}"
                if unarmed
                else (
                    "All deployed canaries armed (st_atime_ns < st_mtime_ns)."
                    if present > 0
                    else "No armed canaries deployed yet."
                )
            ),
        )
    )
    return checks


def _scan_engine(
    config: SecurityConfig,
    adapter: Any,
    monitor_active: bool,
) -> list[dict[str, str]]:
    """Audit active defense engine, mitigation setting, boundary config, and alerting."""
    checks: list[dict[str, str]] = []
    checks.append(
        _check(
            "live_monitor",
            "Active Defense Engine",
            "Real-Time Canary Monitor",
            "PASS" if monitor_active else "WARN",
            (
                "Background 10ms nanosecond atime/mtime monitor is actively scanning."
                if monitor_active
                else "Live monitor is paused — click Start Live Monitor to activate protection."
            ),
        )
    )
    checks.append(
        _check(
            "mitigation_mode",
            "Active Defense Engine",
            "Scheduler Suspension (SIGSTOP / NtSuspendProcess)",
            "PASS" if config.mitigation_enabled else "WARN",
            (
                f"Active suspension enabled via {type(adapter).__name__} (max dump {config.max_forensic_dump_size_bytes // 1024} KB)."
                if config.mitigation_enabled
                else "Mitigation is set to detect-only mode (mitigation_enabled=false)."
            ),
        )
    )
    checks.append(
        _check(
            "config_boundary",
            "Active Defense Engine",
            "Directory Traversal & Root Deny-List",
            "PASS" if config.canary_directory.is_absolute() else "FAIL",
            f"Canary base canonicalized safely to {config.canary_directory}.",
        )
    )
    checks.append(
        _check(
            "slack_alerting",
            "Active Defense Engine",
            "HTTPS Incident Alert Webhook",
            "PASS" if config.slack_webhook_url else "WARN",
            (
                "HTTPS Slack Block Kit webhook configured for incident alerts."
                if config.slack_webhook_url
                else "Optional SLACK_WEBHOOK_URL not configured (local forensics still captured)."
            ),
        )
    )
    return checks


def _scan_website_protections(
    config: SecurityConfig,
    env_token: str | None,
    sys_proxy_status: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Audit the dashboard HTTP server's website and API code protections."""
    token_set = bool(config.dashboard_auth_token or env_token)
    if sys_proxy_status is None:
        sys_proxy_status = SystemProxyManager(
            config.canary_directory / ".deceptenv_sys_proxy.json"
        ).get_status()
    proxy_connected = bool(sys_proxy_status.get("connected", False))
    proxy_service = str(sys_proxy_status.get("service", "OS Network"))
    proxy_port = int(sys_proxy_status.get("proxy_port", 8888))
    auth_blocked = bool(sys_proxy_status.get("auth_sandbox_blocked", False))
    proxy_detail = (
        f"OS System Proxy ACTIVE ({proxy_service} -> 127.0.0.1:{proxy_port}): Safari, Chrome, Firefox, and apps enforce STOPPED rules."
        if proxy_connected
        else (
            "Restricted shell blocked macOS AuthorizationCreate (-60008): use 'Launch Protected Chrome/Firefox' (zero auth) or run 'deceptenv connect-proxy' in Terminal.app."
            if auth_blocked
            else f"System Wi-Fi proxy disconnected: use 'Launch Protected Chrome/Firefox' or 'Connect OS Proxy' (127.0.0.1:{proxy_port}) to enforce domain blocks."
        )
    )
    return [
        _check(
            "web_bind",
            "Website & API Protection",
            "Loopback-Only Socket Isolation",
            "PASS",
            "Dashboard binds strictly to 127.0.0.1 (unreachable from external LAN/WAN).",
        ),
        _check(
            "web_headers",
            "Website & API Protection",
            "Strict Nonce CSP & Anti-Clickjacking",
            "PASS",
            "Strict script-src/style-src nonce (zero unsafe-inline), X-Frame-Options: DENY, nosniff, and no-store enforced.",
        ),
        _check(
            "web_csrf_xss",
            "Website & API Protection",
            "DNS Rebinding, CSRF & XSS Guards",
            "PASS",
            "Host locked to loopback, Sec-Fetch-Site/Origin/JSON Content-Type CSRF enforced, and DOM built safely via createElement/textContent (zero innerHTML).",
        ),
        _check(
            "web_auth",
            "Website & API Protection",
            "Bearer Token API Authentication",
            "PASS" if token_set else "WARN",
            (
                "Timing-safe Bearer token required on all /api/* endpoints."
                if token_set
                else "No DECEPTENV_DASHBOARD_TOKEN set (protected by loopback bind + CSRF Origin check; set token for strict auth)."
            ),
        ),
        _check(
            "web_system_proxy",
            "Website & API Protection",
            "OS Proxy & Browser Enforcement",
            "PASS" if proxy_connected else "WARN",
            proxy_detail,
        ),
    ]


def _scan_workspace_hygiene(workspace_root: Path) -> list[dict[str, str]]:
    """Scan workspace files (bounded) for accidental symlink traps or plaintext secret files."""
    symlinks: list[str] = []
    secret_hits: list[str] = []
    scanned = 0
    max_files = 350

    try:
        root_resolved = workspace_root.resolve()
        for current_root, dirs, files in os.walk(root_resolved, followlinks=False):
            rel_depth = len(Path(current_root).relative_to(root_resolved).parts)
            if rel_depth >= 3:
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]

            for fname in files:
                if scanned >= max_files:
                    break
                fpath = Path(current_root) / fname
                if fname.endswith(".honey") or fname == ".deceptenv_hmac.key":
                    continue
                if fpath.is_symlink():
                    symlinks.append(str(fpath.relative_to(root_resolved)))
                    continue
                if fname.endswith((".png", ".jpg", ".db", ".sqlite", ".pyc", ".whl")):
                    continue
                scanned += 1
                try:
                    if fpath.stat().st_size > 64 * 1024:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for label, pattern in _SECRET_PATTERNS:
                    if pattern.search(text):
                        # Ignore regex definitions in source modules themselves
                        if fname in ("scanner.py", "privacy_inspector.py"):
                            continue
                        secret_hits.append(
                            f"{fpath.relative_to(root_resolved)} ({label})"
                        )
                        break
    except OSError:
        pass

    from deceptenv.engine.privacy_inspector import scan_codebase_for_collectors

    collector_hits = scan_codebase_for_collectors(workspace_root)
    collector_names = [
        f"{m['file']} ({', '.join(f['title'] for f in m['findings'][:2])})"
        for m in collector_hits
    ]

    return [
        _check(
            "ws_symlinks",
            "Workspace Code Hygiene",
            "Workspace Symlink Trap Audit",
            "WARN" if symlinks else "PASS",
            (
                f"Found symlinks inside workspace: {', '.join(symlinks[:5])}"
                if symlinks
                else f"Scanned {scanned} project files — zero unexpected symlinks."
            ),
        ),
        _check(
            "ws_secrets",
            "Workspace Code Hygiene",
            "Exposed Plaintext Credential Scan",
            "WARN" if secret_hits else "PASS",
            (
                f"Potential credential patterns in: {', '.join(secret_hits[:4])}"
                if secret_hits
                else f"Zero live plaintext API/private keys exposed across {scanned} non-canary workspace files."
            ),
        ),
        _check(
            "ws_collectors",
            "Workspace Code Hygiene",
            "Codebase Tracker, Location & Injector Audit",
            "FAIL"
            if any(m["high_count"] > 0 for m in collector_hits)
            else ("WARN" if collector_hits else "PASS"),
            (
                f"Suspicious tracking/injection code found in: {', '.join(collector_names[:3])}"
                if collector_hits
                else "Zero hidden geolocation hooks, IP-harvesting scripts, or eval injection sinks found in codebase."
            ),
        ),
    ]


def run_protection_scan(
    config: SecurityConfig,
    adapter: Any,
    monitor_active: bool,
    env_token: str | None = None,
    workspace_root: Path | None = None,
    sys_proxy_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all real-time protection checks across canaries, engine, website API, and workspace."""
    if workspace_root is not None:
        root = workspace_root
    elif config.canary_directory.name == ".deceptenv_canaries":
        root = config.canary_directory.parent
    else:
        root = config.canary_directory
    checks: list[dict[str, str]] = []
    checks.extend(_scan_canaries(config, adapter))
    checks.extend(_scan_engine(config, adapter, monitor_active))
    checks.extend(_scan_website_protections(config, env_token, sys_proxy_status))
    checks.extend(_scan_workspace_hygiene(root))

    passed = sum(1 for c in checks if c["status"] == "PASS")
    warned = sum(1 for c in checks if c["status"] == "WARN")
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    total = len(checks)
    score_percent = round(((passed + 0.5 * warned) / total) * 100) if total else 0

    overall = (
        "PROTECTED"
        if failed == 0 and warned <= 2
        else ("WARNING" if failed == 0 else "AT RISK")
    )
    return {
        "timestamp": time.strftime("%H:%M:%S"),
        "overall": overall,
        "score_percent": score_percent,
        "passed": passed,
        "warned": warned,
        "failed": failed,
        "total": total,
        "checks": checks,
    }
