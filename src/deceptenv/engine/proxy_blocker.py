"""Zero-privilege local HTTP/HTTPS CONNECT filter proxy for real-time domain & tracker blocking."""

from __future__ import annotations

import ipaddress
import logging
import select
import socket
import socketserver
import threading
import time
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable
from urllib.parse import urlparse

from deceptenv.engine.privacy_inspector import BlockerManager

logger = logging.getLogger(__name__)

_PROXY_TIMEOUT_S = 8.0
_CLIENT_SOCKET_TIMEOUT_S = 10.0
_RELAY_IDLE_TIMEOUT_S = 300.0
_RELAY_CHUNK_BYTES = 16384
_MAX_HTTP_BODY_BYTES = 512 * 1024
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def _has_ctl_or_crlf(value: str) -> bool:
    return (
        any(ord(ch) < 32 and ch != "\t" for ch in value)
        or "\r" in value
        or "\n" in value
    )


def _resolve_safe_upstream(
    host: str,
    port: int,
    *,
    blocked_ports: frozenset[int] = frozenset({8080, 8888}),
    allow_private_upstream: bool = False,
) -> list[tuple[Any, Any]]:
    """Resolve upstream targets while rejecting link-local/metadata/multicast/private/loopback SSRF targets."""
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid upstream port {port}")

    host_clean = host.strip("[]")
    if port in blocked_ports and host_clean.lower() in (
        "localhost",
        "127.0.0.1",
        "::1",
    ):
        raise ValueError(f"Blocked proxy self/dashboard port {port}")

    infos = socket.getaddrinfo(host_clean, port, type=socket.SOCK_STREAM)
    safe_targets: list[tuple[Any, Any]] = []
    for family, socktype, proto, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%")[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError(f"Blocked unsafe upstream IP {ip_str}")
        if not allow_private_upstream:
            if (
                not ip_obj.is_global
                or ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_reserved
            ):
                raise ValueError(f"Blocked private/loopback upstream IP {ip_str}")
        elif ip_obj.is_loopback and port in blocked_ports:
            raise ValueError(f"Blocked loopback SSRF target port {port}")
        safe_targets.append(((family, socktype, proto), sockaddr))
    return safe_targets


class _ThreadingProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class FilterProxyController:
    """Runs an unprivileged 127.0.0.1 HTTP/HTTPS filter proxy enforcing BlockerManager rules in real time."""

    def __init__(
        self,
        blocker_getter: Callable[[], BlockerManager],
        on_event: Callable[[dict[str, Any]], None] | None = None,
        port: int = 8888,
        *,
        blocked_ports: Iterable[int] = (8080, 8888),
        allow_private_upstream: bool = False,
    ) -> None:
        self._blocker_getter = blocker_getter
        self._on_event = on_event
        self.port = port
        self.blocked_ports: frozenset[int] = frozenset(blocked_ports)
        self.allow_private_upstream = allow_private_upstream
        self._server: _ThreadingProxyServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._conn_sem = threading.BoundedSemaphore(512)
        self.inspected_count = 0
        self.blocked_count = 0

    def is_running(self) -> bool:
        with self._lock:
            return (
                self._server is not None
                and self._thread is not None
                and self._thread.is_alive()
            )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active": self._server is not None
                and self._thread is not None
                and self._thread.is_alive(),
                "host": "127.0.0.1",
                "port": self.port,
                "inspected": self.inspected_count,
                "blocked": self.blocked_count,
            }

    def _build_proxy_handler(self) -> type[BaseHTTPRequestHandler]:
        controller = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                try:
                    self.connection.settimeout(_CLIENT_SOCKET_TIMEOUT_S)
                except OSError as e:
                    logger.debug(f"Failed setting proxy client socket timeout: {e}")

            def _evaluate_host(self, host: str, port: int, method: str) -> bool:
                """Return True to allow connection, False if blocked by DeceptEnv rules."""
                t0 = time.perf_counter()
                blocker = controller._blocker_getter()
                with controller._lock:
                    controller.inspected_count += 1

                status = blocker.check_host_status(host)
                if status == "CONTINUED":
                    return True
                if status == "STOPPED":
                    ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    controller._record_block(host, port, method, ms, "Rule STOPPED")
                    return False

                known = blocker.match_known_collector(host)
                if known is not None:
                    cat, desc = known
                    dec = blocker.register_detection(
                        target=host,
                        ips=[],
                        data_types=[cat],
                        findings=[
                            {
                                "prevention": f"Stop & block {host} ({desc}) via DeceptEnv Blocker."
                            }
                        ],
                        source="live_proxy",
                    )
                    ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if dec["action"] == "STOPPED":
                        controller._record_block(
                            host, port, method, ms, f"Auto-Blocked Tracker ({cat})"
                        )
                        return False
                    controller._record_block(
                        host,
                        port,
                        method,
                        ms,
                        f"Blocked pending user permission ({cat})",
                    )
                    return False

                return True

            def _send_blocked(self, host: str, reason: str) -> None:
                body = (
                    f"403 Forbidden - Blocked in real time by DeceptEnv ({host}: {reason})\n"
                ).encode("utf-8")
                try:
                    self.send_response(403, "Blocked by DeceptEnv")
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError as e:
                    logger.debug(f"Failed sending proxy 403 response for {host}: {e}")

            def _connect_upstream(self, host: str, port: int) -> socket.socket:
                targets = _resolve_safe_upstream(
                    host,
                    port,
                    blocked_ports=controller.blocked_ports
                    | frozenset({controller.port}),
                    allow_private_upstream=controller.allow_private_upstream,
                )
                last_err: Exception = OSError("Unable to connect")
                for (family, socktype, proto), sockaddr in targets:
                    sock = socket.socket(family, socktype, proto)
                    sock.settimeout(_PROXY_TIMEOUT_S)
                    try:
                        sock.connect(sockaddr)
                        return sock
                    except OSError as e:
                        last_err = e
                        sock.close()
                raise last_err

            def do_CONNECT(self) -> None:
                if not controller._conn_sem.acquire(blocking=False):
                    self.send_error(503, "Proxy connection limit reached")
                    return
                try:
                    target = self.path.strip()
                    if not target or _has_ctl_or_crlf(target):
                        self.send_error(400, "Invalid CONNECT target")
                        return
                    if target.startswith("["):
                        if "]:" in target:
                            host, port_s = target[1:].split("]:", 1)
                        elif target.endswith("]"):
                            host, port_s = target[1:-1], "443"
                        else:
                            self.send_error(400, "Bad IPv6 target")
                            return
                    elif ":" in target:
                        host, port_s = target.rsplit(":", 1)
                        if ":" in host:
                            self.send_error(400, "Invalid host:port syntax")
                            return
                    else:
                        host, port_s = target, "443"

                    try:
                        port = int(port_s)
                    except ValueError:
                        self.send_error(400, "Bad port")
                        return
                    if port < 1 or port > 65535 or not host:
                        self.send_error(400, "Invalid host or port")
                        return

                    if not self._evaluate_host(host, port, "CONNECT"):
                        self._send_blocked(host, "Collector/Site Stopped")
                        return

                    try:
                        upstream = self._connect_upstream(host, port)
                    except ValueError as e:
                        self._send_blocked(host, str(e))
                        return
                    except OSError:
                        self.send_error(502, "Upstream connection failed")
                        return

                    try:
                        self.send_response(200, "Connection Established")
                        self.end_headers()
                    except OSError:
                        upstream.close()
                        return
                    self.close_connection = True
                    _relay_bidirectional(self.connection, upstream)
                finally:
                    controller._conn_sem.release()

            def _handle_http_proxy(self) -> None:
                if not controller._conn_sem.acquire(blocking=False):
                    self.send_error(503, "Proxy connection limit reached")
                    return
                try:
                    self._handle_http_proxy_inner()
                finally:
                    controller._conn_sem.release()

            def _handle_http_proxy_inner(self) -> None:
                if _has_ctl_or_crlf(self.path) or _has_ctl_or_crlf(self.command):
                    self.send_error(400, "Invalid request line")
                    return
                try:
                    parsed = urlparse(self.path)
                    host_hdr = self.headers.get("Host", "")
                    parsed_hdr = urlparse(f"http://{host_hdr}") if host_hdr else None
                    host = (
                        parsed.hostname
                        or (parsed_hdr.hostname if parsed_hdr else None)
                        or ""
                    )
                    port = (
                        parsed.port or (parsed_hdr.port if parsed_hdr else None) or 80
                    )
                except ValueError:
                    self.send_error(400, "Malformed URL or Host header")
                    return
                if not host or port < 1 or port > 65535:
                    self.send_error(400, "Missing or invalid host/port")
                    return

                if not self._evaluate_host(host, port, self.command):
                    self._send_blocked(host, "Collector/Site Stopped")
                    return

                if "chunked" in (self.headers.get("Transfer-Encoding", "").lower()):
                    self.send_error(501, "Chunked request bodies not supported")
                    return

                req_path = parsed.path or "/"
                if parsed.query:
                    req_path = f"{req_path}?{parsed.query}"
                if _has_ctl_or_crlf(req_path):
                    self.send_error(400, "Invalid path")
                    return

                try:
                    content_len = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self.send_error(400, "Invalid Content-Length")
                    return
                if content_len < 0 or content_len > _MAX_HTTP_BODY_BYTES:
                    self.send_error(413, "Payload too large")
                    return

                req_lines = [f"{self.command} {req_path} HTTP/1.1"]
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in _HOP_BY_HOP_HEADERS:
                        continue
                    if _has_ctl_or_crlf(k) or _has_ctl_or_crlf(v):
                        self.send_error(400, "Invalid header")
                        return
                    req_lines.append(f"{k}: {v}")
                req_lines.append("Connection: close")
                try:
                    raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1")
                except UnicodeEncodeError:
                    self.send_error(400, "Non-latin-1 header characters rejected")
                    return

                try:
                    upstream = self._connect_upstream(host, port)
                except ValueError as e:
                    self._send_blocked(host, str(e))
                    return
                except OSError:
                    self.send_error(502, "Upstream HTTP error")
                    return

                try:
                    body = self.rfile.read(content_len) if content_len > 0 else b""
                    upstream.sendall(raw_req + body)

                    while True:
                        chunk = upstream.recv(_RELAY_CHUNK_BYTES)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                    self.wfile.flush()
                except OSError as e:
                    logger.debug(f"HTTP proxy relay error for {host}:{port}: {e}")
                finally:
                    upstream.close()
                    self.close_connection = True

            def do_GET(self) -> None:
                self._handle_http_proxy()

            def do_POST(self) -> None:
                self._handle_http_proxy()

            def do_HEAD(self) -> None:
                self._handle_http_proxy()

            def do_PUT(self) -> None:
                self._handle_http_proxy()

            def do_DELETE(self) -> None:
                self._handle_http_proxy()

            def do_PATCH(self) -> None:
                self._handle_http_proxy()

            def do_OPTIONS(self) -> None:
                self._handle_http_proxy()

            def log_message(self, format: str, *args: Any) -> None:
                return

        return _ProxyHandler

    def start(self) -> bool:
        with self._lock:
            if self._server is not None:
                return True
            handler_cls = self._build_proxy_handler()

            try:
                srv = _ThreadingProxyServer(("127.0.0.1", self.port), handler_cls)
                self.port = int(srv.server_address[1])
                t = threading.Thread(
                    target=srv.serve_forever, name="deceptenv-filter-proxy", daemon=True
                )
                t.start()
                self._server = srv
                self._thread = t
                return True
            except OSError as e:
                logger.warning(
                    f"Failed to start filter proxy on 127.0.0.1:{self.port}: {e}"
                )
                return False

    def _record_block(
        self, host: str, port: int, method: str, latency_ms: float, reason: str
    ) -> None:
        with self._lock:
            self.blocked_count += 1
        if self._on_event is not None:
            self._on_event(
                {
                    "host": host,
                    "port": port,
                    "method": method,
                    "latency_ms": latency_ms,
                    "reason": reason,
                }
            )

    def stop(self) -> None:
        with self._lock:
            srv = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        if thread is not None:
            thread.join(timeout=1.5)


def _relay_bidirectional(
    client_sock: socket.socket, upstream_sock: socket.socket
) -> None:
    """Shuttle encrypted CONNECT tunnel bytes cleanly without holding root certs."""
    sockets = [client_sock, upstream_sock]
    try:
        while True:
            readable, _, exceptional = select.select(
                sockets, [], sockets, _RELAY_IDLE_TIMEOUT_S
            )
            if exceptional or not readable:
                break
            for src in readable:
                dst = upstream_sock if src is client_sock else client_sock
                try:
                    data = src.recv(_RELAY_CHUNK_BYTES)
                except OSError:
                    return
                if not data:
                    return
                try:
                    dst.sendall(data)
                except OSError:
                    return
    finally:
        for sock in (upstream_sock, client_sock):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            upstream_sock.close()
        except OSError:
            pass
