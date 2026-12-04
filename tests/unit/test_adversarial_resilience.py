"""Adversarial fuzz, concurrency stress, and fault-injection resilience tests."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from http.client import HTTPMessage
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from deceptenv.canary.deployer import CanaryDeployer
from deceptenv.canary.registry import CanaryRegistry
from deceptenv.config import SecurityConfig, load_config
from deceptenv.engine.forensics import ForensicsExtractor
from deceptenv.engine.mitigator import ThreatMitigator
from deceptenv.engine.monitor import CanaryMonitor
from deceptenv.engine.privacy_inspector import (
    BlockerManager,
    inspect_website_target,
    normalize_and_validate_url,
)
from deceptenv.engine.proxy_blocker import FilterProxyController
from deceptenv.exceptions import ConfigurationError


def _web_handler(
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    raw_body: bytes = b"",
) -> Any:
    from deceptenv.web import DashboardHandler

    h = DashboardHandler.__new__(DashboardHandler)
    h.command = method
    h.path = path
    h.request_version = "HTTP/1.1"
    h.requestline = f"{method} {path} HTTP/1.1"
    h.client_address = ("127.0.0.1", 12345)
    h.rfile = BytesIO(raw_body)
    h.wfile = BytesIO()
    h._headers_buffer = []
    msg = HTTPMessage()
    for k, v in (headers or {}).items():
        msg[k] = v
    if raw_body and "Content-Length" not in msg:
        msg["Content-Length"] = str(len(raw_body))
    h.headers = msg
    h.send_response = lambda code, m=None: setattr(h, "_test_status", code)
    h.send_error = lambda code, m=None: setattr(h, "_test_status", code)
    h.send_header = lambda k, v: None
    h.end_headers = lambda: None
    return h


def test_dashboard_rejects_malformed_headers_and_json_type_confusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import deceptenv.web as web_mod

    cdir = tmp_path / ".deceptenv_canaries"
    cdir.mkdir()
    monkeypatch.setattr(
        web_mod, "_CACHED_CONFIG", SecurityConfig(canary_directory=cdir)
    )
    monkeypatch.setattr(web_mod, "_AUTH_TOKEN", None)
    monkeypatch.setattr(
        web_mod, "_CACHED_BLOCKER", BlockerManager(cdir / ".deceptenv_blocker.json")
    )

    # Malformed Host headers must return 400 cleanly (never crash urlparse)
    for bad_host in ("[invalid", "localhost:notaport", "127.0.0.1:99999"):
        h = _web_handler("GET", "/healthz", headers={"Host": bad_host})
        h.do_GET()
        assert h._test_status == 400

    # Malformed Origin must be blocked with 403 cleanly
    for bad_origin in ("http://[::1", "javascript:alert(1)", "file:///etc/passwd"):
        h = _web_handler("POST", "/api/scan", headers={"Origin": bad_origin})
        h.do_POST()
        assert h._test_status == 403

    # JSON type confusion: string "false" must NOT evaluate bool("false") == True
    h_mode = _web_handler(
        "POST",
        "/api/blocker/mode",
        headers={"Content-Type": "application/json"},
        raw_body=json.dumps({"auto_block": "false"}).encode("utf-8"),
    )
    h_mode.do_POST()
    assert h_mode._test_status == 400
    assert web_mod._get_blocker().auto_block is False

    # JSON type confusion on /api/inspect and /api/blocker/decide
    h_insp = _web_handler(
        "POST",
        "/api/inspect",
        headers={"Content-Type": "application/json"},
        raw_body=json.dumps({"url": ["evil.example"]}).encode("utf-8"),
    )
    h_insp.do_POST()
    assert h_insp._test_status == 400

    h_dec = _web_handler(
        "POST",
        "/api/blocker/decide",
        headers={"Content-Type": "application/json"},
        raw_body=json.dumps({"id": 999, "action": "stop"}).encode("utf-8"),
    )
    h_dec.do_POST()
    assert h_dec._test_status == 400

    # Binary non-UTF8 POST body returns 400
    h_bin = _web_handler(
        "POST",
        "/api/blocker/mode",
        headers={"Content-Type": "application/json"},
        raw_body=b"\xff\xfe\xfd",
    )
    h_bin.do_POST()
    assert h_bin._test_status == 400

    # Broken pipe during write is caught without raising
    class _BrokenStream:
        def write(self, data: bytes) -> int:
            raise BrokenPipeError("client gone")

    h_pipe = _web_handler("GET", "/healthz")
    h_pipe.wfile = _BrokenStream()
    h_pipe.do_GET()
    assert h_pipe._test_status == 200


def test_proxy_malformed_requests_unicode_headers_and_saturation(
    tmp_path: Path,
) -> None:
    mgr = BlockerManager(tmp_path / "blocker.json")
    ctrl = FilterProxyController(lambda: mgr, port=0)
    handler_cls = ctrl._build_proxy_handler()

    def _run_proxy_req(
        method: str, target: str, hdrs: dict[str, str] | None = None
    ) -> int:
        h = handler_cls.__new__(handler_cls)
        h.command = method
        h.path = target
        h.request_version = "HTTP/1.1"
        h.requestline = f"{method} {target} HTTP/1.1"
        h.client_address = ("127.0.0.1", 40000)
        h.rfile = BytesIO()
        h.wfile = BytesIO()
        h._headers_buffer = []
        msg = HTTPMessage()
        for k, v in (hdrs or {}).items():
            msg[k] = v
        h.headers = msg
        h.send_response = lambda code, m=None: setattr(h, "_test_status", code)
        h.send_error = lambda code, m=None: setattr(h, "_test_status", code)
        h.send_header = lambda k, v: None
        h.end_headers = lambda: None
        getattr(h, f"do_{method}")()
        return int(getattr(h, "_test_status", 0))

    assert _run_proxy_req("CONNECT", ":443") == 400
    assert _run_proxy_req("CONNECT", "example.com:443:80") == 400
    assert _run_proxy_req("CONNECT", "example.com:65536") == 400
    assert _run_proxy_req("CONNECT", "[bad:443") == 400
    assert _run_proxy_req("GET", "http://[::1/bad", {"Host": "[::1"}) == 400
    assert (
        _run_proxy_req("GET", "http://example.com:notaport/x", {"Host": "example.com"})
        == 400
    )
    assert (
        _run_proxy_req(
            "GET",
            "http://clean.example/x",
            {"Host": "clean.example", "X-Bad": "\u2603"},
        )
        == 400
    )

    # Semaphore saturation returns 503 cleanly
    acquired: list[bool] = []
    while len(acquired) < 1024 and ctrl._conn_sem.acquire(blocking=False):
        acquired.append(True)
    try:
        assert len(acquired) >= 128
        assert _run_proxy_req("CONNECT", "clean.example:443") == 503
        assert (
            _run_proxy_req("GET", "http://clean.example/", {"Host": "clean.example"})
            == 503
        )
    finally:
        for _ in acquired:
            ctrl._conn_sem.release()


def test_blocker_concurrent_stress_and_corrupted_state(tmp_path: Path) -> None:
    state_file = tmp_path / "blocker.json"
    state_file.write_text('{"auto_block": "yes", "stopped": ["bad"], "continued": 42}')
    mgr = BlockerManager(state_file)
    assert mgr.stopped == {} and mgr.continued == {}

    errors: list[Exception] = []

    def _worker(tid: int) -> None:
        try:
            for i in range(15):
                res = mgr.register_detection(
                    target=f"site-{tid}-{i}.example.com",
                    ips=["93.184.216.34"],
                    data_types=["Location"],
                    findings=[{"prevention": "Block"}],
                    source="website_scan",
                )
                entry_id = res["entry"]["id"]
                mgr.decide(entry_id, "stop" if i % 2 == 0 else "continue")
                mgr.check_host_status(f"sub.site-{tid}-{i}.example.com")
                _ = mgr.blocked_ips()
                _ = mgr.snapshot()
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors
    reloaded = BlockerManager(state_file)
    assert len(reloaded.stopped) + len(reloaded.continued) > 0


def test_privacy_inspector_port_ssrf_and_redos_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad in (
        "https://example.com:999999",
        "https://example.com:abc",
        "http://[broken",
        "ftp://example.com/file",
        "https://user:pass@example.com",
    ):
        with pytest.raises(ValueError):
            normalize_and_validate_url(bad)

    for internal_ip in ("100.64.0.1", "192.168.1.1", "127.0.0.1", "fe80::1"):
        monkeypatch.setattr(
            "socket.getaddrinfo",
            lambda host, port, _ip=internal_ip, **kw: [(2, 1, 6, "", (_ip, port))],
        )
        with pytest.raises(ValueError, match="Blocked"):
            normalize_and_validate_url("evil.rebind.example")

    # Pathological large repeated payload must inspect quickly without ReDoS
    huge_html = (
        '<form action="/x"><input name="email"></form>'
        + ("<div>" + "a" * 500 + "</div>") * 350
        + "<script>navigator.geolocation.getCurrentPosition(()=>{})</script>"
    )
    t0 = time.perf_counter()
    rep = inspect_website_target("", code_snippet=huge_html, allow_network=False)
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.5
    assert rep["risk_level"] == "HIGH"


def test_config_bool_string_rejection_and_webhook_private_ip_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for private_hook in (
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://10.0.0.5/hook",
    ):
        with pytest.raises(ValidationError):
            SecurityConfig(canary_directory=tmp_path, slack_webhook_url=private_hook)

    monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "")
    monkeypatch.setenv("DECEPTENV_DASHBOARD_TOKEN", "")
    monkeypatch.delenv("DECEPTENV_CANARY_DIR", raising=False)

    cfg = load_config()
    assert cfg.slack_webhook_url is None
    assert cfg.dashboard_auth_token is None

    (tmp_path / "deceptenv.json").write_text('{"mitigation_enabled": "false"}')
    with pytest.raises(ConfigurationError, match="boolean"):
        load_config()

    (tmp_path / "deceptenv.json").write_text('{"canary_directory": 123}')
    with pytest.raises(ConfigurationError, match="canary_directory"):
        load_config()


@pytest.mark.asyncio
async def test_monitor_survives_pid_lookup_exception_and_mitigator_bool_pid(
    tmp_path: Path,
) -> None:
    reg = CanaryRegistry()
    canary = tmp_path / "env.honey"
    CanaryDeployer(tmp_path).deploy_env_file()
    canary = CanaryDeployer.get_env_file_path(tmp_path)
    reg.register(canary)

    mon = CanaryMonitor(tmp_path, reg)
    seen: list[int] = []

    async def _cb(pid: int, path: Path) -> None:
        seen.append(pid)

    calls = 0

    def _flaky_attr(path: Path) -> int | None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient psutil glitch")
        return 43210

    mon.debounce_seconds = 0.0
    mon.queue.put_nowait(canary)
    mon.queue.put_nowait(canary)

    with patch.object(mon.platform, "find_pid_accessing_file", side_effect=_flaky_attr):
        task = asyncio.create_task(mon._process_events(_cb))
        await asyncio.sleep(0.15)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert seen == [43210]

    mit = ThreatMitigator(ForensicsExtractor(SecurityConfig(canary_directory=tmp_path)))
    assert await mit.freeze_threat(True) is None  # type: ignore[arg-type]
    assert await mit.freeze_threat(False) is None  # type: ignore[arg-type]


def test_forensics_skips_malformed_maps_lines_gracefully(tmp_path: Path) -> None:
    config = SecurityConfig(canary_directory=tmp_path)
    forensics = ForensicsExtractor(config)
    maps_file = tmp_path / "maps"
    mem_file = tmp_path / "mem"
    mem_file.write_bytes(b"https://c2.example/beacon " + b"B" * 2048)
    maps_file.write_text(
        "CORRUPTED_LINE\nNOTHEX-1000 r-xp 00 00:00 0\n0000-0800 r-xp 00 00:00 0\n"
    )
    orig_open = open

    def _fake_open(p: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
        if str(p).endswith("/maps"):
            return orig_open(maps_file, mode, *a, **kw)
        if str(p).endswith("/mem"):
            return orig_open(mem_file, mode, *a, **kw)
        return orig_open(p, mode, *a, **kw)

    with patch("os.name", "posix"), patch("os.path.exists", return_value=True):
        with patch("builtins.open", side_effect=_fake_open):
            dumped = forensics.dump_memory(os.getpid())
    assert b"https://c2.example/beacon" in dumped
