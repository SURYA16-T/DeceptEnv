"""Tests for deceptenv.web — REST API endpoints and dashboard handler."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

# ---------------------------------------------------------------------------
# Lightweight HTTP test helpers — no real sockets needed
# ---------------------------------------------------------------------------


def _make_handler(
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
) -> Any:
    """Create a DashboardHandler wired to in-memory buffers."""
    from deceptenv.web import DashboardHandler

    handler = DashboardHandler.__new__(DashboardHandler)
    handler.path = path
    handler.command = method

    # Wire wfile to a BytesIO so we can read the response
    handler.wfile = BytesIO()
    handler.rfile = BytesIO(body)

    # Build a minimal headers object
    from http.client import HTTPMessage

    msg = HTTPMessage()
    for k, v in (headers or {}).items():
        msg[k] = v
    handler.headers = msg

    # Stub log and response-sending internals
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.client_address = ("127.0.0.1", 9999)
    handler.request_version = "HTTP/1.1"
    handler._headers_buffer: list[bytes] = []

    return handler


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestDashboardAuth:
    """S2: dashboard_auth_token enforcement."""

    def test_api_open_when_no_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)
        monkeypatch.delenv("DECEPTENV_DASHBOARD_TOKEN", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

        import deceptenv.web as web_mod

        monkeypatch.setattr(web_mod, "_CACHED_CONFIG", None)

        handler = _make_handler("GET", "/api/canaries")
        assert handler._check_auth() is True

    def test_api_rejects_missing_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)
        monkeypatch.delenv("DECEPTENV_DASHBOARD_TOKEN", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

        import deceptenv.web as web_mod
        from deceptenv.config import SecurityConfig

        mock_config = SecurityConfig(
            canary_directory=tmp_path,
            dashboard_auth_token="secret123",  # noqa: S106
        )
        monkeypatch.setattr(web_mod, "_CACHED_CONFIG", mock_config)

        handler = _make_handler("GET", "/api/canaries")
        handler.send_response = lambda code: setattr(handler, "_test_status", code)
        handler.send_header = lambda k, v: None
        handler.end_headers = lambda: None

        assert handler._check_auth() is False

    def test_api_accepts_valid_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)
        monkeypatch.delenv("DECEPTENV_DASHBOARD_TOKEN", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

        import deceptenv.web as web_mod
        from deceptenv.config import SecurityConfig

        mock_config = SecurityConfig(
            canary_directory=tmp_path,
            dashboard_auth_token="secret123",  # noqa: S106
        )
        monkeypatch.setattr(web_mod, "_CACHED_CONFIG", mock_config)

        handler = _make_handler(
            "GET",
            "/api/canaries",
            headers={"Authorization": "Bearer secret123"},
        )
        assert handler._check_auth() is True

    def test_api_enforces_module_auth_token_when_config_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)
        monkeypatch.delenv("DECEPTENV_DASHBOARD_TOKEN", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

        import deceptenv.web as web_mod
        from deceptenv.config import SecurityConfig

        mock_config = SecurityConfig(
            canary_directory=tmp_path, dashboard_auth_token=None
        )
        monkeypatch.setattr(web_mod, "_CACHED_CONFIG", mock_config)
        monkeypatch.setattr(web_mod, "_AUTH_TOKEN", "env_secret")

        unauth = _make_handler("GET", "/api/canaries")
        unauth.send_response = lambda code: setattr(unauth, "_test_status", code)
        unauth.send_header = lambda k, v: None
        unauth.end_headers = lambda: None
        assert unauth._check_auth() is False

        auth = _make_handler(
            "GET",
            "/api/canaries",
            headers={"Authorization": "Bearer env_secret"},
        )
        assert auth._check_auth() is True


class TestDashboardRoutes:
    """Test GET / and /api/status routes directly."""

    def test_get_dashboard_html(self) -> None:
        handler = _make_handler("GET", "/")
        handler.send_response = lambda code: setattr(handler, "_test_status", code)
        handler.send_header = lambda k, v: None
        handler.end_headers = lambda: None

        handler.do_GET()
        assert getattr(handler, "_test_status", None) == 200
        body = handler.wfile.getvalue().decode("utf-8")
        assert "DeceptEnv Threat Telemetry" in body
        assert "escapeHtml" in body
        assert "/favicon.ico" in body
        assert "{{CSP_NONCE}}" not in body

    def test_security_headers_and_csrf_origin_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import deceptenv.web as web_mod
        from deceptenv.config import SecurityConfig

        monkeypatch.setattr(
            web_mod,
            "_CACHED_CONFIG",
            SecurityConfig(canary_directory=tmp_path, dashboard_auth_token=None),
        )
        monkeypatch.setattr(web_mod, "_AUTH_TOKEN", None)

        captured_headers: dict[str, str] = {}
        html_h = _make_handler("GET", "/")
        html_h.send_response = lambda code: setattr(html_h, "_test_status", code)
        html_h.send_header = lambda k, v: captured_headers.__setitem__(k, v)
        html_h.end_headers = lambda: None
        html_h.do_GET()
        assert getattr(html_h, "_test_status", None) == 200
        assert captured_headers.get("X-Frame-Options") == "DENY"
        assert captured_headers.get("X-Content-Type-Options") == "nosniff"
        csp = captured_headers.get("Content-Security-Policy", "")
        assert "script-src 'nonce-" in csp
        assert "style-src 'nonce-" in csp
        assert "unsafe-inline" not in csp

        # Untrusted Host header (DNS rebinding) must be blocked (403)
        rebind_h = _make_handler(
            "GET", "/api/status", headers={"Host": "attacker.example:8080"}
        )
        rebind_h.send_response = lambda code: setattr(rebind_h, "_test_status", code)
        rebind_h.send_header = lambda k, v: None
        rebind_h.end_headers = lambda: None
        rebind_h.do_GET()
        assert getattr(rebind_h, "_test_status", None) == 403

        # Oversized POST Content-Length must be rejected (413)
        big_h = _make_handler(
            "POST",
            "/api/scan",
            headers={"Host": "localhost:8080", "Content-Length": "100000"},
        )
        big_h.send_response = lambda code: setattr(big_h, "_test_status", code)
        big_h.send_header = lambda k, v: None
        big_h.end_headers = lambda: None
        big_h.do_POST()
        assert getattr(big_h, "_test_status", None) == 413

        # Cross-origin POST must be blocked (403)
        evil_post = _make_handler(
            "POST", "/api/scan", headers={"Origin": "https://evil.example"}
        )
        evil_post.send_response = lambda code: setattr(evil_post, "_test_status", code)
        evil_post.send_header = lambda k, v: None
        evil_post.end_headers = lambda: None
        evil_post.do_POST()
        assert getattr(evil_post, "_test_status", None) == 403

        # Localhost Origin POST must succeed
        ok_post = _make_handler(
            "POST", "/api/scan", headers={"Origin": "http://localhost:8080"}
        )
        ok_post.send_response = lambda code: setattr(ok_post, "_test_status", code)
        ok_post.send_header = lambda k, v: None
        ok_post.end_headers = lambda: None
        ok_post.do_POST()
        assert getattr(ok_post, "_test_status", None) == 200

    def test_protection_scan_and_monitor_toggle_api(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json
        import os

        import deceptenv.web as web_mod
        from deceptenv.canary.deployer import CanaryDeployer
        from deceptenv.config import SecurityConfig

        cdir = tmp_path / ".deceptenv_canaries"
        cdir.mkdir()
        deployer = CanaryDeployer(cdir)
        deployer.deploy_env_file()

        monkeypatch.setenv("DECEPTENV_CANARY_DIR", str(cdir))
        monkeypatch.setattr(
            web_mod,
            "_CACHED_CONFIG",
            SecurityConfig(canary_directory=cdir, dashboard_auth_token="tok"),
        )
        monkeypatch.setattr(web_mod, "_CACHED_ADAPTER", None)

        scan_h = _make_handler(
            "GET", "/api/scan", headers={"Authorization": "Bearer tok"}
        )
        scan_h.send_response = lambda code: setattr(scan_h, "_test_status", code)
        scan_h.send_header = lambda k, v: None
        scan_h.end_headers = lambda: None
        scan_h.do_GET()
        assert getattr(scan_h, "_test_status", None) == 200
        scan_res = json.loads(scan_h.wfile.getvalue().decode("utf-8"))
        assert scan_res["success"] is True
        assert scan_res["scan"]["total"] >= 10
        assert any(
            c["id"] == "web_headers" and c["status"] == "PASS"
            for c in scan_res["scan"]["checks"]
        )

        # Verify self-harm protection in terminate_frozen_threat
        term_self = web_mod.terminate_frozen_threat(os.getpid())
        assert term_self["success"] is False

        # Verify terminating a stopped child / zombie threat succeeds without TimeoutExpired
        import signal
        import subprocess
        import sys
        import time

        sub = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        try:
            if hasattr(signal, "SIGSTOP"):
                os.kill(sub.pid, signal.SIGSTOP)
                time.sleep(0.05)
            term_child = web_mod.terminate_frozen_threat(sub.pid)
            assert term_child["success"] is True
        finally:
            if sub.poll() is None:
                if hasattr(signal, "SIGCONT"):
                    try:
                        os.kill(sub.pid, signal.SIGCONT)
                    except OSError:
                        pass
                sub.kill()
            sub.wait(timeout=2)

        # Start and stop live monitor cleanly via POST endpoints
        start_h = _make_handler(
            "POST", "/api/monitor/start", headers={"Authorization": "Bearer tok"}
        )
        start_h.send_response = lambda code: setattr(start_h, "_test_status", code)
        start_h.send_header = lambda k, v: None
        start_h.end_headers = lambda: None
        try:
            start_h.do_POST()
            assert getattr(start_h, "_test_status", None) == 200
            start_data = json.loads(start_h.wfile.getvalue().decode("utf-8"))
            assert start_data["monitor_active"] is True
        finally:
            stop_h = _make_handler(
                "POST", "/api/monitor/stop", headers={"Authorization": "Bearer tok"}
            )
            stop_h.send_response = lambda code: setattr(stop_h, "_test_status", code)
            stop_h.send_header = lambda k, v: None
            stop_h.end_headers = lambda: None
            stop_h.do_POST()
            assert getattr(stop_h, "_test_status", None) == 200

    def test_get_and_head_favicon(self) -> None:
        get_h = _make_handler("GET", "/favicon.ico")
        get_h.send_response = lambda code: setattr(get_h, "_test_status", code)
        get_h.send_header = lambda k, v: None
        get_h.end_headers = lambda: None
        get_h.do_GET()
        assert getattr(get_h, "_test_status", None) == 200
        assert b"<svg" in get_h.wfile.getvalue()

        head_h = _make_handler("HEAD", "/favicon.ico")
        head_h.send_response = lambda code: setattr(head_h, "_test_status", code)
        head_h.send_header = lambda k, v: None
        head_h.end_headers = lambda: None
        head_h.do_HEAD()
        assert getattr(head_h, "_test_status", None) == 200
        assert head_h.wfile.getvalue() == b""

    def test_get_api_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        import deceptenv.web as web_mod
        from deceptenv.config import SecurityConfig

        monkeypatch.setattr(
            web_mod,
            "_CACHED_CONFIG",
            SecurityConfig(canary_directory=tmp_path, dashboard_auth_token=None),
        )
        monkeypatch.setattr(web_mod, "_AUTH_TOKEN", None)

        handler = _make_handler("GET", "/api/status")
        handler.send_response = lambda code: setattr(handler, "_test_status", code)
        handler.send_header = lambda k, v: None
        handler.end_headers = lambda: None

        handler.do_GET()
        assert getattr(handler, "_test_status", None) == 200
        data = json.loads(handler.wfile.getvalue().decode("utf-8"))
        assert "platform" in data
        assert "canaries" in data
        assert "incidents" in data


class TestGetCanaryList:
    """Test get_canary_list() with mocked platform adapter."""

    def test_returns_list(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)
        monkeypatch.delenv("DECEPTENV_DASHBOARD_TOKEN", raising=False)
        monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

        import deceptenv.web as web_mod

        monkeypatch.setattr(web_mod, "_CACHED_CONFIG", None)
        monkeypatch.setattr(web_mod, "_CACHED_ADAPTER", None)

        result = web_mod.get_canary_list()
        assert isinstance(result, list)
        for item in result:
            assert "id" in item
            assert "status" in item


class TestGetSystemMetrics:
    """Test get_system_metrics() returns expected structure."""

    def test_metrics_structure(self) -> None:
        from deceptenv.web import get_system_metrics

        metrics = get_system_metrics()
        assert "ram_mb" in metrics
        assert "cpu_percent" in metrics
        assert "uptime_seconds" in metrics
        assert isinstance(metrics["ram_mb"], float)


class TestStateMutation:
    """Test _STATE is properly locked and mutated."""

    def test_state_initial_values(self) -> None:
        from deceptenv.web import _STATE

        assert "events_processed" in _STATE
        assert "threats_neutralized" in _STATE
        assert "incidents" in _STATE


def test_get_canary_list_preserves_atime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Polling get_canary_list must preserve st_atime < st_mtime so it never trips CanaryMonitor."""
    import os

    import deceptenv.web as web_mod
    from deceptenv.canary.deployer import CanaryDeployer
    from deceptenv.config import SecurityConfig

    deployer = CanaryDeployer(tmp_path)
    env_p = deployer.deploy_env_file()
    before_st = os.stat(env_p)
    assert before_st.st_atime_ns < before_st.st_mtime_ns

    monkeypatch.setenv("DECEPTENV_CANARY_DIR", str(tmp_path))
    monkeypatch.setattr(
        web_mod, "_CACHED_CONFIG", SecurityConfig(canary_directory=tmp_path)
    )
    monkeypatch.setattr(web_mod, "_CACHED_ADAPTER", None)
    monkeypatch.setattr(web_mod, "_HASH_CACHE", {})

    rows1 = web_mod.get_canary_list()
    rows2 = web_mod.get_canary_list()
    after_st = os.stat(env_p)
    assert any(r["id"] == "env_file" and r["status"] == "ARMED" for r in rows1)
    assert rows1 == rows2
    assert after_st.st_atime_ns < after_st.st_mtime_ns


def test_web_healthz_csrf_ctype_init_clean_and_proxy_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    import deceptenv.web as web_mod
    from deceptenv.config import SecurityConfig
    from deceptenv.engine.privacy_inspector import BlockerManager

    cdir = tmp_path / ".deceptenv_canaries"
    cdir.mkdir()
    monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(
        web_mod,
        "_CACHED_CONFIG",
        SecurityConfig(canary_directory=cdir, dashboard_auth_token="sec"),
    )
    monkeypatch.setattr(web_mod, "_AUTH_TOKEN", "sec")
    monkeypatch.setattr(web_mod, "_CACHED_ADAPTER", None)
    monkeypatch.setattr(
        web_mod, "_CACHED_BLOCKER", BlockerManager(cdir / ".deceptenv_blocker.json")
    )

    # /healthz works unauthenticated even when DECEPTENV_DASHBOARD_TOKEN is set
    hz = _make_handler("GET", "/healthz")
    hz.send_response = lambda code: setattr(hz, "_test_status", code)
    hz.send_header = lambda k, v: None
    hz.end_headers = lambda: None
    hz.do_GET()
    assert hz._test_status == 200
    assert json.loads(hz.wfile.getvalue().decode("utf-8"))["status"] == "ok"

    hz_head = _make_handler("HEAD", "/healthz")
    hz_head.send_response = lambda code: setattr(hz_head, "_test_status", code)
    hz_head.send_header = lambda k, v: None
    hz_head.end_headers = lambda: None
    hz_head.do_HEAD()
    assert hz_head._test_status == 200

    # Sec-Fetch-Site: cross-site rejected with 403
    sfs = _make_handler(
        "POST",
        "/api/scan",
        headers={"Authorization": "Bearer sec", "Sec-Fetch-Site": "cross-site"},
    )
    sfs.send_response = lambda code: setattr(sfs, "_test_status", code)
    sfs.send_header = lambda k, v: None
    sfs.end_headers = lambda: None
    sfs.do_POST()
    assert sfs._test_status == 403

    # Non-JSON Content-Type rejected with 415 on JSON POST routes
    bad_ct = _make_handler(
        "POST",
        "/api/inspect",
        headers={
            "Authorization": "Bearer sec",
            "Content-Type": "text/plain",
            "Content-Length": "10",
        },
    )
    bad_ct.send_response = lambda code: setattr(bad_ct, "_test_status", code)
    bad_ct.send_header = lambda k, v: None
    bad_ct.end_headers = lambda: None
    bad_ct.do_POST()
    assert bad_ct._test_status == 415

    # /api/init and /api/clean routes work end-to-end
    for route in (
        "/api/init",
        "/api/clean",
        "/api/incidents/clear",
        "/api/blocker/clear",
    ):
        rh = _make_handler("POST", route, headers={"Authorization": "Bearer sec"})
        rh.send_response = lambda code, target=rh: setattr(target, "_test_status", code)
        rh.send_header = lambda k, v: None
        rh.end_headers = lambda: None
        rh.do_POST()
        assert rh._test_status == 200
        assert json.loads(rh.wfile.getvalue().decode("utf-8"))["success"] is True

    # /api/blocker/export returns downloadable text rules
    exp = _make_handler(
        "GET", "/api/blocker/export", headers={"Authorization": "Bearer sec"}
    )
    exp.send_response = lambda code: setattr(exp, "_test_status", code)
    exp.send_header = lambda k, v: None
    exp.end_headers = lambda: None
    exp.do_GET()
    assert exp._test_status == 200
    assert b"Permissions-Policy:" in exp.wfile.getvalue()

    # Proxy event logs safely with Proxy (...) label (no kernel_task misattribution)
    web_mod._on_proxy_block_event(
        {
            "host": "api.ipify.org",
            "port": 443,
            "method": "CONNECT",
            "latency_ms": 0.4,
            "reason": "Rule STOPPED",
        }
    )
    assert str(web_mod._STATE["last_threat"]).startswith("Proxy (")

    # Unknown action / endpoint return 404
    nf = _make_handler("POST", "/api/unknown", headers={"Authorization": "Bearer sec"})
    nf.send_error = lambda code, msg=None: setattr(nf, "_test_status", code)
    nf.do_POST()
    assert nf._test_status == 404


def test_pac_endpoint_system_proxy_browser_launch_and_proxy_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    import deceptenv.web as web_mod
    from deceptenv.config import SecurityConfig
    from deceptenv.engine.privacy_inspector import BlockerManager

    cdir = tmp_path / ".deceptenv_canaries"
    cdir.mkdir()
    monkeypatch.setattr(
        web_mod, "_CACHED_CONFIG", SecurityConfig(canary_directory=cdir)
    )
    monkeypatch.setattr(web_mod, "_AUTH_TOKEN", None)
    monkeypatch.setattr(web_mod, "_CACHED_ADAPTER", None)
    monkeypatch.setattr(
        web_mod, "_CACHED_BLOCKER", BlockerManager(cdir / ".deceptenv_blocker.json")
    )

    # 1. GET /proxy.pac and HEAD /proxy.pac
    pac = _make_handler("GET", "/proxy.pac")
    pac.send_response = lambda code: setattr(pac, "_test_status", code)
    pac.send_header = lambda k, v: None
    pac.end_headers = lambda: None
    pac.do_GET()
    assert pac._test_status == 200
    pac_txt = pac.wfile.getvalue().decode("utf-8")
    assert "FindProxyForURL" in pac_txt
    assert f"PROXY 127.0.0.1:{web_mod._PROXY.port}; DIRECT" in pac_txt

    pac_h = _make_handler("HEAD", "/proxy.pac")
    pac_h.send_response = lambda code: setattr(pac_h, "_test_status", code)
    pac_h.send_header = lambda k, v: None
    pac_h.end_headers = lambda: None
    pac_h.do_HEAD()
    assert pac_h._test_status == 200

    # 2. Proxy incident deduplication collapses consecutive duplicate host blocks cleanly
    with web_mod._LOCK:
        web_mod._STATE["incidents"] = []
        base_events = int(web_mod._STATE["events_processed"])
    for _ in range(3):
        web_mod._on_proxy_block_event(
            {
                "host": "doubleclick.net",
                "port": 443,
                "method": "CONNECT",
                "latency_ms": 0.2,
                "reason": "Rule STOPPED",
            }
        )
    with web_mod._LOCK:
        assert int(web_mod._STATE["events_processed"]) == base_events + 3
        assert len(web_mod._STATE["incidents"]) == 1
        assert web_mod._STATE["incidents"][0]["count"] == 3

    # 3. POST /api/proxy/test rejects invalid hosts cleanly
    bad_test = _make_handler(
        "POST",
        "/api/proxy/test",
        headers={
            "Content-Type": "application/json",
            "Content-Length": "22",
        },
        body=b'{"host": "127.0.0.1"}',
    )
    bad_test.send_response = lambda code: setattr(bad_test, "_test_status", code)
    bad_test.send_header = lambda k, v: None
    bad_test.end_headers = lambda: None
    bad_test.do_POST()
    assert bad_test._test_status == 400

    # 4. POST /api/proxy/system & /api/browser/launch route cleanly via mocked helpers
    class _FakeSysProxy:
        def get_status(self, proxy_port: int = 8888) -> dict[str, Any]:
            return {
                "platform": "darwin",
                "connected": False,
                "env_wired": False,
                "service": "Wi-Fi",
                "proxy_port": proxy_port,
                "browser_available": "Google Chrome",
                "backup_exists": False,
            }

        def connect(
            self, proxy_port: int = 8888, *, allow_gui_prompt: bool = True
        ) -> dict[str, Any]:
            return {
                "success": True,
                "system_proxy": {
                    **self.get_status(proxy_port),
                    "connected": True,
                },
                "message": "Connected",
            }

        def disconnect(
            self, proxy_port: int = 8888, *, allow_gui_prompt: bool = False
        ) -> dict[str, Any]:
            return {
                "success": True,
                "system_proxy": self.get_status(proxy_port),
                "message": "Disconnected",
            }

    monkeypatch.setattr(web_mod, "_CACHED_SYS_PROXY", _FakeSysProxy())
    monkeypatch.setattr(web_mod._PROXY, "is_running", lambda: True)
    monkeypatch.setattr(
        web_mod,
        "launch_protected_browser",
        lambda **_kw: {
            "success": True,
            "browser": "Google Chrome",
            "message": "Launched Chrome",
        },
    )

    sp_bad = _make_handler(
        "POST",
        "/api/proxy/system",
        headers={"Content-Type": "application/json", "Content-Length": "19"},
        body=b'{"action": "bogus"}',
    )
    sp_bad.send_response = lambda code: setattr(sp_bad, "_test_status", code)
    sp_bad.send_header = lambda k, v: None
    sp_bad.end_headers = lambda: None
    sp_bad.do_POST()
    assert sp_bad._test_status == 400

    sp_conn = _make_handler(
        "POST",
        "/api/proxy/system",
        headers={"Content-Type": "application/json", "Content-Length": "21"},
        body=b'{"action": "connect"}',
    )
    sp_conn.send_response = lambda code: setattr(sp_conn, "_test_status", code)
    sp_conn.send_header = lambda k, v: None
    sp_conn.end_headers = lambda: None
    sp_conn.do_POST()
    assert sp_conn._test_status == 200
    assert (
        json.loads(sp_conn.wfile.getvalue().decode("utf-8"))["system_proxy"][
            "connected"
        ]
        is True
    )

    sp_disc = _make_handler(
        "POST",
        "/api/proxy/system",
        headers={"Content-Type": "application/json", "Content-Length": "24"},
        body=b'{"action": "disconnect"}',
    )
    sp_disc.send_response = lambda code: setattr(sp_disc, "_test_status", code)
    sp_disc.send_header = lambda k, v: None
    sp_disc.end_headers = lambda: None
    sp_disc.do_POST()
    assert sp_disc._test_status == 200

    br_launch = _make_handler(
        "POST",
        "/api/browser/launch",
        headers={"Content-Type": "application/json", "Content-Length": "22"},
        body=b'{"browser": "firefox"}',
    )
    br_launch.send_response = lambda code: setattr(br_launch, "_test_status", code)
    br_launch.send_header = lambda k, v: None
    br_launch.end_headers = lambda: None
    br_launch.do_POST()
    assert br_launch._test_status == 200
    assert (
        json.loads(br_launch.wfile.getvalue().decode("utf-8"))["browser"]
        == "Google Chrome"
    )

    # 5. POST /api/permissions validates booleans and enforces Local-Only gating
    from deceptenv.platform.proxy_config import NetworkSecurityPermissions

    monkeypatch.setattr(
        web_mod,
        "_CACHED_PERMS",
        NetworkSecurityPermissions(cdir / ".deceptenv_permissions.json"),
    )
    p_bad = _make_handler(
        "POST",
        "/api/permissions",
        headers={"Content-Type": "application/json", "Content-Length": "28"},
        body=b'{"network_inspection": "no"}',
    )
    p_bad.send_response = lambda code: setattr(p_bad, "_test_status", code)
    p_bad.send_header = lambda k, v: None
    p_bad.end_headers = lambda: None
    p_bad.do_POST()
    assert p_bad._test_status == 400

    p_local_body = json.dumps(
        {
            "network_inspection": False,
            "system_proxy_control": False,
            "browser_isolation": True,
        }
    ).encode("utf-8")
    p_local = _make_handler(
        "POST",
        "/api/permissions",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(p_local_body)),
        },
        body=p_local_body,
    )
    p_local.send_response = lambda code: setattr(p_local, "_test_status", code)
    p_local.send_header = lambda k, v: None
    p_local.end_headers = lambda: None
    p_local.do_POST()
    assert p_local._test_status == 200
    p_local_data = json.loads(p_local.wfile.getvalue().decode("utf-8"))
    assert p_local_data["permissions"]["mode"] == "local_only"

    sp_blocked = _make_handler(
        "POST",
        "/api/proxy/system",
        headers={"Content-Type": "application/json", "Content-Length": "21"},
        body=b'{"action": "connect"}',
    )
    sp_blocked.send_response = lambda code: setattr(sp_blocked, "_test_status", code)
    sp_blocked.send_header = lambda k, v: None
    sp_blocked.end_headers = lambda: None
    sp_blocked.do_POST()
    assert sp_blocked._test_status == 403
