"""Comprehensive unit tests for deceptenv.engine.proxy_blocker."""

from __future__ import annotations

import socket
import threading
from http.client import HTTPMessage
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

from deceptenv.engine.privacy_inspector import BlockerManager
from deceptenv.engine.proxy_blocker import (
    FilterProxyController,
    _relay_bidirectional,
    _resolve_safe_upstream,
)


def _make_proxy_handler(
    controller: FilterProxyController,
    method: str,
    target: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> Any:
    handler_cls = controller._build_proxy_handler()
    h = handler_cls.__new__(handler_cls)
    h.command = method
    h.path = target
    h.request_version = "HTTP/1.1"
    h.requestline = f"{method} {target} HTTP/1.1"
    h.client_address = ("127.0.0.1", 55555)
    h.rfile = BytesIO(body)
    h.wfile = BytesIO()
    h._headers_buffer = []
    h.close_connection = True

    msg = HTTPMessage()
    for k, v in (headers or {}).items():
        msg[k] = v
    h.headers = msg
    h.send_response = lambda code, msg_txt=None: setattr(h, "_test_status", code)
    h.send_error = lambda code, msg_txt=None: setattr(h, "_test_status", code)
    h.send_header = lambda k, v: None
    h.end_headers = lambda: None
    return h


def test_resolve_safe_upstream_ssrf_and_port_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="Invalid upstream port"):
        _resolve_safe_upstream("example.com", 0)
    with pytest.raises(ValueError, match="Invalid upstream port"):
        _resolve_safe_upstream("example.com", 70000)
    with pytest.raises(ValueError, match="Blocked proxy self/dashboard port"):
        _resolve_safe_upstream("127.0.0.1", 8080)

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
        ],
    )
    with pytest.raises(ValueError, match="Blocked unsafe upstream IP"):
        _resolve_safe_upstream("meta.example.com", 80)

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))
        ],
    )
    with pytest.raises(ValueError, match="Blocked private/loopback upstream IP"):
        _resolve_safe_upstream("rebind.example.com", 443, allow_private_upstream=False)

    ok_targets = _resolve_safe_upstream(
        "internal.local", 9000, allow_private_upstream=True
    )
    assert len(ok_targets) == 1

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    pub_targets = _resolve_safe_upstream("example.com", 443)
    assert len(pub_targets) == 1


def test_proxy_connect_rules_trackers_and_validation(tmp_path: Path) -> None:
    mgr = BlockerManager(tmp_path / "blocker.json")
    events: list[dict[str, Any]] = []
    ctrl = FilterProxyController(lambda: mgr, on_event=events.append, port=0)

    # Bad port & CRLF target rejected with 400
    h_bad_port = _make_proxy_handler(ctrl, "CONNECT", "example.com:notaport")
    h_bad_port.do_CONNECT()
    assert h_bad_port._test_status == 400

    h_crlf = _make_proxy_handler(ctrl, "CONNECT", "example.com:443\r\nEvil: 1")
    h_crlf.do_CONNECT()
    assert h_crlf._test_status == 400

    h_bad_v6 = _make_proxy_handler(ctrl, "CONNECT", "[::1")
    h_bad_v6.do_CONNECT()
    assert h_bad_v6._test_status == 400

    # Known tracker blocked in Ask-Before-Stop AND recorded as event
    h_trk = _make_proxy_handler(ctrl, "CONNECT", "api.ipify.org:443")
    h_trk.do_CONNECT()
    assert h_trk._test_status == 403
    assert b"403 Forbidden" in h_trk.wfile.getvalue()
    assert len(events) == 1

    # Explicitly CONTINUED rule passes host evaluation
    pending_id = mgr.snapshot()["pending"][0]["id"]
    mgr.decide(pending_id, "continue")
    h_allow = _make_proxy_handler(ctrl, "CONNECT", "api.ipify.org:443")
    assert h_allow._evaluate_host("api.ipify.org", 443, "CONNECT") is True

    # STOPPED rule blocks subdomain in real time
    mgr.set_auto_block(True)
    mgr.register_detection(
        target="tracker.example.com",
        ips=[],
        data_types=["Location Tracking"],
        findings=[{"prevention": "Block"}],
        source="website_scan",
    )
    h_sub = _make_proxy_handler(ctrl, "CONNECT", "cdn.tracker.example.com:443")
    h_sub.do_CONNECT()
    assert h_sub._test_status == 403
    assert ctrl.stats()["blocked"] == 2


def test_proxy_http_methods_tunnel_and_security_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr = BlockerManager(tmp_path / "blocker.json")
    ctrl = FilterProxyController(lambda: mgr, port=8888)

    # Missing host -> 400
    h_no_host = _make_proxy_handler(ctrl, "GET", "/")
    h_no_host.do_GET()
    assert h_no_host._test_status == 400

    # Chunked request body -> 501
    h_chunked = _make_proxy_handler(
        ctrl,
        "POST",
        "http://clean.example.com/api",
        headers={"Host": "clean.example.com", "Transfer-Encoding": "chunked"},
    )
    h_chunked.do_POST()
    assert h_chunked._test_status == 501

    # Oversized body -> 413
    h_big = _make_proxy_handler(
        ctrl,
        "PUT",
        "http://clean.example.com/upload",
        headers={"Host": "clean.example.com", "Content-Length": "9999999"},
    )
    h_big.do_PUT()
    assert h_big._test_status == 413

    # Upstream forwarding via socketpair
    upstream_end, remote_server = socket.socketpair()
    captured_req: list[bytes] = []

    def _serve_once() -> None:
        captured_req.append(remote_server.recv(4096))
        remote_server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        remote_server.close()

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()

    h_get = _make_proxy_handler(
        ctrl,
        "GET",
        "http://clean.example.com/hello?a=1",
        headers={"Host": "clean.example.com", "Proxy-Connection": "keep-alive"},
    )
    monkeypatch.setattr(h_get, "_connect_upstream", lambda host, port: upstream_end)
    h_get.do_GET()
    t.join(timeout=2)
    assert b"HTTP/1.1 200 OK" in h_get.wfile.getvalue()
    assert b"Proxy-Connection" not in captured_req[0]


def test_relay_bidirectional_and_controller_lifecycle(tmp_path: Path) -> None:
    c_app, c_proxy = socket.socketpair()
    u_proxy, u_server = socket.socketpair()

    def _tunnel() -> None:
        _relay_bidirectional(c_proxy, u_proxy)

    relay_t = threading.Thread(target=_tunnel, daemon=True)
    relay_t.start()
    c_app.sendall(b"hello")
    assert u_server.recv(5) == b"hello"
    u_server.sendall(b"world")
    assert c_app.recv(5) == b"world"
    c_app.close()
    u_server.close()
    relay_t.join(timeout=2)

    mgr = BlockerManager(tmp_path / "blocker.json")
    ctrl = FilterProxyController(lambda: mgr, port=0)
    assert ctrl.start() is True
    assert ctrl.is_running() is True
    assert ctrl.stats()["active"] is True
    ctrl.stop()
    assert ctrl.is_running() is False
