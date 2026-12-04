"""DeceptEnv Web Dashboard Backend & Asset Server.

Serves a security-hardened localhost web dashboard on http://127.0.0.1:8080 with:
- Live background CanaryMonitor daemon catching real unauthorized reads in real time
- Built-in Website & Project Code Protection audit scanner (canaries, headers, auth, workspace)
- Real-time HTTP/HTTPS Filter Proxy integration (127.0.0.1:8888)
- Responsive action controls (Start/Pause Live Monitor, Scan Protections, Simulate, Deploy, Clean)
- Security hardening: per-request CSP script/style nonce, anti-clickjacking headers, strict CSRF
  (`Sec-Fetch-Site`, `Origin`, JSON `Content-Type`), slowloris socket timeout, DOM XSS escaping,
  and timing-safe Bearer authentication (`DECEPTENV_DASHBOARD_TOKEN`).
"""

from __future__ import annotations

import asyncio
import atexit
import hashlib
import importlib.resources
import json
import logging
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import psutil

from deceptenv import __version__
from deceptenv.canary.deployer import (
    CanaryDeployer,
    clean_all_canaries,
    deploy_all_canaries,
    discover_canary_paths,
)
from deceptenv.canary.registry import CanaryRegistry
from deceptenv.config import SecurityConfig, load_config
from deceptenv.engine.forensics import ForensicsExtractor
from deceptenv.engine.mitigator import ThreatMitigator
from deceptenv.engine.monitor import CanaryMonitor
from deceptenv.engine.notifier import SlackNotifier
from deceptenv.engine.privacy_inspector import (
    BlockerManager,
    enforce_ip_blocker_on_sockets,
    inspect_website_target,
    scan_codebase_for_collectors,
)
from deceptenv.engine.proxy_blocker import FilterProxyController
from deceptenv.engine.scanner import run_protection_scan
from deceptenv.exceptions import CanaryRegistryCorruption, OSPrimitiveError
from deceptenv.platform import get_platform_adapter
from deceptenv.platform.proxy_config import (
    NetworkSecurityPermissions,
    SystemProxyManager,
    launch_protected_browser,
)

logger = logging.getLogger("deceptenv.web")

_AUTH_TOKEN: str | None = os.environ.get("DECEPTENV_DASHBOARD_TOKEN")
_TERMINATE_ROUTE_RE = re.compile(r"^/api/threats/(\d+)/terminate$")
_SAFE_CONNECT_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_POST_BODY_BYTES = 65536
_SOCKET_TIMEOUT_S = 10.0
_JSON_BODY_POST_ROUTES = frozenset(
    {
        "/api/inspect",
        "/api/blocker/decide",
        "/api/blocker/mode",
        "/api/proxy/test",
        "/api/proxy/system",
        "/api/browser/launch",
        "/api/permissions",
    }
)
_SIM_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()

psutil.cpu_percent(interval=None)  # Warm up baseline CPU delta measurement

_STATE: dict[str, Any] = {
    "start_time": time.time(),
    "events_processed": 0,
    "threats_neutralized": 0,
    "last_threat": "None",
    "avg_mitigation_ms": 0.0,
    "incidents": [],
    "last_scan": None,
    "last_inspection": None,
    "poll_cycles": 0,
    "active_sockets": 0,
    "last_poll_time": "-",
}
_LOCK = threading.Lock()

_CACHED_CONFIG: SecurityConfig | None = None
_CACHED_ADAPTER: Any = None
_CACHED_BLOCKER: BlockerManager | None = None
_CACHED_SYS_PROXY: SystemProxyManager | None = None
_CACHED_PERMS: NetworkSecurityPermissions | None = None
_CONNECTED_SYS_PROXY: bool = False
_HASH_CACHE: dict[Path, tuple[int, int, str]] = {}

_ASSETS = importlib.resources.files("deceptenv.assets")
FAVICON_SVG: bytes = _ASSETS.joinpath("favicon.svg").read_bytes()
DASHBOARD_HTML: str = _ASSETS.joinpath("dashboard.html").read_text(encoding="utf-8")


def _get_config() -> SecurityConfig:
    global _CACHED_CONFIG
    with _CACHE_LOCK:
        if _CACHED_CONFIG is None:
            _CACHED_CONFIG = load_config()
        return _CACHED_CONFIG


def _get_adapter() -> Any:
    global _CACHED_ADAPTER
    with _CACHE_LOCK:
        if _CACHED_ADAPTER is None:
            _CACHED_ADAPTER = get_platform_adapter()
        return _CACHED_ADAPTER


def _get_blocker() -> BlockerManager:
    global _CACHED_BLOCKER
    cfg = _get_config()
    with _CACHE_LOCK:
        if _CACHED_BLOCKER is None:
            _CACHED_BLOCKER = BlockerManager(
                cfg.canary_directory / ".deceptenv_blocker.json"
            )
        return _CACHED_BLOCKER


def _get_sys_proxy() -> SystemProxyManager:
    global _CACHED_SYS_PROXY
    cfg = _get_config()
    with _CACHE_LOCK:
        if _CACHED_SYS_PROXY is None:
            _CACHED_SYS_PROXY = SystemProxyManager(
                cfg.canary_directory / ".deceptenv_sys_proxy.json"
            )
        return _CACHED_SYS_PROXY


def _get_permissions() -> NetworkSecurityPermissions:
    global _CACHED_PERMS
    cfg = _get_config()
    with _CACHE_LOCK:
        if _CACHED_PERMS is None:
            _CACHED_PERMS = NetworkSecurityPermissions(
                cfg.canary_directory / ".deceptenv_permissions.json"
            )
        return _CACHED_PERMS


def _restore_sys_proxy_if_owned() -> None:
    global _CONNECTED_SYS_PROXY
    with _CACHE_LOCK:
        owned = _CONNECTED_SYS_PROXY
        _CONNECTED_SYS_PROXY = False
    if not owned:
        return
    try:
        _get_sys_proxy().disconnect(proxy_port=_PROXY.port, allow_gui_prompt=False)
    except Exception as e:
        logger.debug(f"Could not auto-restore OS system proxy: {e}")


atexit.register(_restore_sys_proxy_if_owned)


def _collect_canary_candidates(config: SecurityConfig) -> list[Path]:
    """Gather all workspace and OS-target canary file paths."""
    candidates = discover_canary_paths(config.canary_directory)
    seen = set(candidates)
    for p in _get_adapter().get_target_canary_paths().values():
        if p not in seen:
            seen.add(p)
            candidates.append(p)
    return candidates


def _build_registry(config: SecurityConfig) -> CanaryRegistry:
    """Register existing workspace and target canaries without altering armed timestamps."""
    registry = CanaryRegistry()
    for path in _collect_canary_candidates(config):
        try:
            if path.exists() and path.is_file() and not path.is_symlink():
                registry.register(path)
        except (CanaryRegistryCorruption, OSError):
            continue
    return registry


def _record_incident(
    *,
    pid: int,
    target: str,
    latency_ms: float,
    source: str,
    status: str,
    lineage: list[dict[str, Any]],
    network_sockets: list[dict[str, Any]],
    extracted_urls: list[str],
    can_terminate: bool,
) -> dict[str, Any]:
    proc_name = "Proxy" if pid <= 0 else "Process"
    if lineage:
        proc_name = str(lineage[0].get("name", proc_name))
    elif pid > 0:
        try:
            proc_name = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as e:
            logger.debug(f"Could not resolve process name for PID {pid}: {e}")

    last_threat_label = (
        f"Proxy ({target[:40]})" if pid <= 0 else f"PID {pid} ({proc_name})"
    )

    incident_record: dict[str, Any] = {
        "id": secrets.token_hex(6),
        "timestamp": time.strftime("%H:%M:%S"),
        "pid": pid,
        "target": target,
        "latency_ms": latency_ms,
        "source": source,
        "status": status,
        "can_terminate": can_terminate,
        "lineage": lineage,
        "network_sockets": network_sockets,
        "extracted_urls": extracted_urls,
    }
    with _LOCK:
        _STATE["events_processed"] += 1
        _STATE["threats_neutralized"] += 1
        _STATE["last_threat"] = last_threat_label
        _STATE["avg_mitigation_ms"] = latency_ms
        if (
            source == "PROXY_BLOCKER"
            and _STATE["incidents"]
            and _STATE["incidents"][0].get("source") == "PROXY_BLOCKER"
            and _STATE["incidents"][0].get("target") == target
        ):
            head = _STATE["incidents"][0]
            head["count"] = int(head.get("count", 1)) + 1
            head["timestamp"] = incident_record["timestamp"]
            head["latency_ms"] = latency_ms
            return dict(head)
        incident_record["count"] = 1
        _STATE["incidents"].insert(0, incident_record)
        if len(_STATE["incidents"]) > 100:
            del _STATE["incidents"][100:]
    return incident_record


class _MonitorController:
    """Manages an in-process async CanaryMonitor background thread for the Web Dashboard."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Future[Any] | None = None
        self._monitor: CanaryMonitor | None = None
        self._started_event: threading.Event | None = None
        self._ctrl_lock = threading.Lock()
        self._op_depth = 0

    def is_running(self) -> bool:
        with self._ctrl_lock:
            return self._thread is not None and self._thread.is_alive()

    def refresh_targets(self) -> None:
        """Sync newly deployed canaries into the running monitor and refresh baselines."""
        with self._ctrl_lock:
            monitor = self._monitor
            loop = self._loop
        if monitor is not None and loop is not None and not loop.is_closed():
            for p in _collect_canary_candidates(_get_config()):
                try:
                    if p.exists() and p.is_file() and not p.is_symlink():
                        monitor.registry.register(p)
                except (CanaryRegistryCorruption, OSError):
                    continue
            loop.call_soon_threadsafe(monitor.set_paused, False)

    @contextmanager
    def pause_during(self) -> Iterator[None]:
        """Temporarily pause live monitoring around self-initiated canary file mutations."""
        with self._ctrl_lock:
            self._op_depth += 1
            monitor = self._monitor
            loop = self._loop
            if monitor is not None and loop is not None and not loop.is_closed():
                loop.call_soon_threadsafe(monitor.set_paused, True)
        if monitor is not None:
            time.sleep(0.025)
        try:
            yield
        finally:
            time.sleep(0.025)
            with self._ctrl_lock:
                self._op_depth = max(0, self._op_depth - 1)
                should_resume = self._op_depth == 0
                monitor = self._monitor
                loop = self._loop
            if (
                should_resume
                and monitor is not None
                and loop is not None
                and not loop.is_closed()
            ):
                self.refresh_targets()

    def start(self) -> bool:
        with self._ctrl_lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            ready = threading.Event()
            self._started_event = ready
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(ready,),
                name="deceptenv-web-monitor",
                daemon=True,
            )
            self._thread.start()
        ready.wait(timeout=3.0)
        return self.is_running()

    def stop(self) -> bool:
        with self._ctrl_lock:
            thread = self._thread
            loop = self._loop
            task = self._task
        if thread is None or not thread.is_alive():
            return False
        if loop is not None and not loop.is_closed() and task is not None:
            loop.call_soon_threadsafe(task.cancel)
        thread.join(timeout=2.5)
        with self._ctrl_lock:
            self._thread = None
            self._loop = None
            self._task = None
            self._monitor = None
        return True

    def _run_loop(self, ready: threading.Event) -> None:
        config = _get_config()
        registry = _build_registry(config)
        forensics = ForensicsExtractor(config)
        mitigator = ThreatMitigator(forensics)
        monitor = CanaryMonitor(
            config.canary_directory, registry, include_platform_targets=True
        )
        notifier = SlackNotifier(config)

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._ctrl_lock:
            self._loop = loop
            self._monitor = monitor

        async def _on_live_threat(pid: int, path: Path) -> None:
            t0 = time.perf_counter()
            try:
                report = await mitigator.freeze_threat(pid)
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if report is None:
                    return
                await notifier.notify_incident(report, pid, path)
                is_frozen = config.mitigation_enabled
                _record_incident(
                    pid=pid,
                    target=str(path),
                    latency_ms=latency_ms,
                    source="LIVE_MONITOR",
                    status="FROZEN" if is_frozen else "DETECTED",
                    lineage=[p.model_dump() for p in report.lineage],
                    network_sockets=[s.model_dump() for s in report.network_sockets],
                    extracted_urls=report.extracted_urls,
                    can_terminate=is_frozen,
                )
            except OSPrimitiveError as e:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                logger.warning(
                    f"Live monitor detected PID {pid} on {path} but suspension blocked: {e}"
                )
                report = forensics.capture_snapshot(pid)
                _record_incident(
                    pid=pid,
                    target=str(path),
                    latency_ms=latency_ms,
                    source="LIVE_MONITOR",
                    status="BLOCKED_BY_OS_SANDBOX",
                    lineage=[p.model_dump() for p in report.lineage],
                    network_sockets=[s.model_dump() for s in report.network_sockets],
                    extracted_urls=report.extracted_urls,
                    can_terminate=False,
                )

        def _collect_socket_matches(
            adapter: Any,
            protected: set[int],
            cur_owner: int | str,
            blocked_ips: set[str],
        ) -> tuple[int, list[tuple[int, str, int]]]:
            readable_conns = 0
            hits: list[tuple[int, str, int]] = []
            for p in psutil.process_iter(["pid", "status"]):
                try:
                    pid = int(p.info.get("pid") or 0)
                    if pid <= 1 or pid in protected:
                        continue
                    if p.info.get("status") in (
                        psutil.STATUS_STOPPED,
                        psutil.STATUS_ZOMBIE,
                    ):
                        continue
                    if adapter.get_process_owner(pid) != cur_owner:
                        continue
                    for conn in p.net_connections(kind="inet"):
                        if conn.raddr:
                            readable_conns += 1
                            if blocked_ips and conn.raddr.ip in blocked_ips:
                                hits.append((pid, conn.raddr.ip, int(conn.raddr.port)))
                                break
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
            return readable_conns, hits

        async def _poll_blocked_sockets() -> None:
            adapter = _get_adapter()
            protected = {
                os.getpid(),
                os.getppid(),
                *adapter.get_process_lineage(os.getpid()),
            }
            cur_owner = (
                adapter.get_process_owner(os.getpid())
                if os.name == "nt"
                else os.getuid()
            )
            seen_detect_only: set[tuple[int, str, int]] = set()
            while True:
                blocker = _get_blocker()
                blocked_ips = await asyncio.to_thread(
                    blocker.refresh_stopped_ips, ttl_seconds=15.0
                )
                readable_conns, hits = await asyncio.to_thread(
                    _collect_socket_matches,
                    adapter,
                    protected,
                    cur_owner,
                    blocked_ips,
                )
                for pid, remote_ip, remote_port in hits:
                    hit_key = (pid, remote_ip, remote_port)
                    if not config.mitigation_enabled and hit_key in seen_detect_only:
                        continue
                    t0 = time.perf_counter()
                    try:
                        rep = await mitigator.freeze_threat(pid)
                    except OSPrimitiveError:
                        rep = None
                    ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if rep is not None:
                        if not config.mitigation_enabled:
                            seen_detect_only.add(hit_key)
                            if len(seen_detect_only) > 256:
                                seen_detect_only.clear()
                        _record_incident(
                            pid=pid,
                            target=f"Blocked IP {remote_ip}:{remote_port}",
                            latency_ms=ms,
                            source="IP_AUTO_BLOCKER",
                            status="STOPPED"
                            if config.mitigation_enabled
                            else "DETECTED",
                            lineage=[x.model_dump() for x in rep.lineage],
                            network_sockets=[
                                s.model_dump() for s in rep.network_sockets
                            ],
                            extracted_urls=rep.extracted_urls,
                            can_terminate=config.mitigation_enabled,
                        )
                with _LOCK:
                    _STATE["poll_cycles"] += 1
                    _STATE["active_sockets"] = readable_conns
                    _STATE["last_poll_time"] = time.strftime("%H:%M:%S")
                await asyncio.sleep(1.0)

        async def _runner() -> None:
            mon_task = asyncio.create_task(monitor.start(_on_live_threat))
            sock_task = asyncio.create_task(_poll_blocked_sockets())
            task = asyncio.gather(mon_task, sock_task)
            with self._ctrl_lock:
                self._task = asyncio.ensure_future(task)
            ready.set()
            try:
                await task
            except asyncio.CancelledError:
                mon_task.cancel()
                sock_task.cancel()
                await asyncio.gather(mon_task, sock_task, return_exceptions=True)

        try:
            loop.run_until_complete(_runner())
        finally:
            loop.close()


_MONITOR = _MonitorController()


def _on_proxy_block_event(evt: dict[str, Any]) -> None:
    """Record live HTTP/CONNECT proxy interception into dashboard incident feed."""
    _record_incident(
        pid=0,
        target=f"{evt['method']} {evt['host']}:{evt['port']} ({evt['reason']})",
        latency_ms=float(evt.get("latency_ms", 0.0)),
        source="PROXY_BLOCKER",
        status="STOPPED",
        lineage=[],
        network_sockets=[],
        extracted_urls=[],
        can_terminate=False,
    )


_PROXY = FilterProxyController(
    _get_blocker, on_event=_on_proxy_block_event, port=8888, blocked_ports=(8080, 8888)
)


def test_real_time_proxy_block(host: str | None = None) -> dict[str, Any]:
    """Send a real request through the local 127.0.0.1 filter proxy to verify live 403 blocking."""
    target_host = ""
    if host is not None:
        raw = host.strip()
        if "://" in raw:
            raw = urlparse(raw).hostname or ""
        else:
            raw = raw.split("/")[0].split(":")[0]
        cand = raw.lower().strip(".")
        if (
            not cand
            or not _SAFE_CONNECT_HOST_RE.fullmatch(cand)
            or cand in _ALLOWED_LOCAL_HOSTS
        ):
            return {
                "success": False,
                "error": "Invalid target host for live proxy verification.",
            }
        target_host = cand
    else:
        blocker = _get_blocker()
        snap = blocker.snapshot()
        stopped = snap.get("stopped", [])
        target_host = "api.ipify.org"
        for item in stopped:
            cand = str(item.get("target", ""))
            if (
                cand
                and item.get("source") != "codebase_scan"
                and _SAFE_CONNECT_HOST_RE.fullmatch(cand)
                and cand not in _ALLOWED_LOCAL_HOSTS
            ):
                target_host = cand
                break

    if not _PROXY.is_running():
        if not _PROXY.start():
            return {"success": False, "error": "Filter proxy failed to start."}

    proxy_sock = socket.create_connection(("127.0.0.1", _PROXY.port), timeout=5.0)
    try:
        req = (
            f"CONNECT {target_host}:443 HTTP/1.1\r\nHost: {target_host}:443\r\n\r\n"
        ).encode("ascii")
        proxy_sock.sendall(req)
        raw_resp = proxy_sock.recv(1024).decode("utf-8", errors="replace")
        resp_line = raw_resp.splitlines()[0] if raw_resp else ""
    finally:
        proxy_sock.close()

    return {
        "success": True,
        "target": target_host,
        "proxy": f"127.0.0.1:{_PROXY.port}",
        "response": resp_line,
        "blocked": "403" in resp_line,
    }


def get_system_metrics() -> dict[str, Any]:
    process = psutil.Process()
    ram_mb = process.memory_info().rss / (1024 * 1024)
    with _LOCK:
        start_time = float(_STATE["start_time"])
    return {
        "ram_mb": round(ram_mb, 2),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "uptime_seconds": int(time.time() - start_time),
    }


def get_canary_list() -> list[dict[str, Any]]:
    _get_config()
    adapter = _get_adapter()
    paths = adapter.get_target_canary_paths()

    result = []
    for key, path in paths.items():
        exists = False
        size = 0
        sha = "Not Deployed"
        armed_ts = False
        mode_str = "---"
        try:
            if not path.is_symlink() and path.exists():
                exists = True
                st = os.lstat(path)
                size = st.st_size
                armed_ts = st.st_atime_ns < st.st_mtime_ns
                mode_str = oct(st.st_mode & 0o777) if os.name == "posix" else "0600"
                if path.is_file():
                    resolved = path.resolve()
                    with _LOCK:
                        cached = _HASH_CACHE.get(resolved)
                    if cached and cached[0] == st.st_mtime_ns and cached[1] == size:
                        sha = cached[2]
                    else:
                        try:
                            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                            fd = os.open(path, flags)
                            with os.fdopen(fd, "rb") as f:
                                h = hashlib.sha256(f.read()).hexdigest()
                            # Restore timestamps so dashboard polling does not disarm or trip atime monitors
                            try:
                                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
                            except OSError:
                                pass
                            sha = h[:16] + "..."
                            with _LOCK:
                                _HASH_CACHE[resolved] = (st.st_mtime_ns, size, sha)
                        except OSError:
                            sha = "Protected"
        except OSError:
            exists = False
            size = 0

        result.append(
            {
                "id": key,
                "name": path.name,
                "path": str(path),
                "status": "ARMED" if exists else "INACTIVE",
                "armed_timestamps": armed_ts,
                "mode": mode_str,
                "size_bytes": size,
                "sha256": sha,
            }
        )
    return result


def refresh_protection_scan() -> dict[str, Any]:
    """Run live website + project code protection scan and store snapshot in state."""
    scan = run_protection_scan(
        config=_get_config(),
        adapter=_get_adapter(),
        monitor_active=_MONITOR.is_running(),
        env_token=_AUTH_TOKEN,
        sys_proxy_status=_get_sys_proxy().get_status(_PROXY.port),
    )
    with _LOCK:
        _STATE["last_scan"] = scan
    return scan


def _wait_process_dead(proc: psutil.Process, timeout_s: float) -> bool:
    """Poll until process exits or transitions to ZOMBIE (covers non-child processes)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if proc.status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        time.sleep(0.03)
    return False


def terminate_frozen_threat(pid: int) -> dict[str, Any]:
    """Safely terminate a live-frozen threat process after verifying ownership & lineage guards."""
    if pid <= 0 or pid == os.getpid() or pid == os.getppid():
        return {
            "success": False,
            "error": f"Refusing to terminate protected PID {pid}.",
        }

    adapter = _get_adapter()
    if pid in adapter.get_process_lineage(os.getpid()):
        return {"success": False, "error": f"Refusing to terminate ancestor PID {pid}."}

    current_owner = (
        adapter.get_process_owner(os.getpid()) if os.name == "nt" else os.getuid()
    )
    if adapter.get_process_owner(pid) != current_owner:
        return {"success": False, "error": f"Ownership check failed for PID {pid}."}

    try:
        proc = psutil.Process(pid)
        if os.name == "posix" and hasattr(signal, "SIGCONT"):
            os.kill(pid, signal.SIGCONT)
        proc.terminate()
        if not _wait_process_dead(proc, 1.5):
            proc.kill()
            if not _wait_process_dead(proc, 1.0):
                return {
                    "success": False,
                    "error": f"PID {pid} did not terminate in time.",
                }
    except psutil.NoSuchProcess:
        pass
    except (psutil.AccessDenied, OSError) as e:
        return {"success": False, "error": str(e)}

    with _LOCK:
        for inc in _STATE["incidents"]:
            if inc.get("pid") == pid and inc.get("can_terminate"):
                inc["status"] = "TERMINATED"
                inc["can_terminate"] = False

    return {"success": True, "message": f"Threat PID {pid} terminated safely."}


def execute_attack_simulation() -> dict[str, Any]:
    """Execute a live infostealer attack simulation and capture the mitigation."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    proc: subprocess.Popen[str] | None = None
    script_path: Path | None = None
    report = None
    canary_path: Path | None = None
    duration_ms = 0.0

    with _MONITOR.pause_during():
        try:
            config = _get_config()
            deployer = CanaryDeployer(config.canary_directory)
            forensics = ForensicsExtractor(config)
            mitigator = ThreatMitigator(forensics)

            canary_path = deployer.deploy_env_file()

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", prefix="deceptenv_sim_", delete=False
            ) as tf:
                tf.write(
                    f"""
import time
try:
    with open(r"{canary_path}", "rb") as f:
        _ = f.read()
except OSError:
    pass
print("READY", flush=True)
time.sleep(5)
print("EXFILTRATED", flush=True)
"""
                )
                script_path = Path(tf.name)

            proc = subprocess.Popen(  # noqa: S603
                [sys.executable, str(script_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            if proc.stdout:
                _ = proc.stdout.readline()

            t0 = time.perf_counter()
            report = loop.run_until_complete(mitigator.freeze_threat(proc.pid))
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        finally:
            loop.close()
            if proc is not None:
                try:
                    if proc.poll() is None:
                        if hasattr(signal, "SIGCONT"):
                            try:
                                os.kill(proc.pid, signal.SIGCONT)
                            except OSError:
                                pass
                        proc.kill()
                    proc.wait(timeout=1)
                except (OSError, subprocess.SubprocessError) as e:
                    logger.debug(f"Simulation subprocess cleanup error: {e}")
            if script_path is not None:
                try:
                    script_path.unlink(missing_ok=True)
                except OSError as e:
                    logger.debug(f"Simulation script cleanup error: {e}")

    pid = proc.pid if proc is not None else -1
    if report is not None and proc is not None:
        incident = _record_incident(
            pid=pid,
            target=str(canary_path),
            latency_ms=duration_ms,
            source="SIMULATION",
            status="NEUTRALIZED",
            lineage=[p.model_dump() for p in report.lineage],
            network_sockets=[s.model_dump() for s in report.network_sockets],
            extracted_urls=report.extracted_urls,
            can_terminate=False,
        )
    else:
        with _LOCK:
            _STATE["events_processed"] += 1
        incident = None

    return {
        "success": True,
        "pid": pid,
        "latency_ms": duration_ms,
        "incident": incident,
    }


class _DashboardHTTPServer(ThreadingHTTPServer):
    """Hardened loopback HTTP server with daemon worker threads and fast socket reuse."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class DashboardHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing CSP nonces, CSRF guards, Host allowlisting, and Bearer auth."""

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(_SOCKET_TIMEOUT_S)
        except OSError as e:
            logger.debug(f"Failed setting client socket timeout: {e}")

    def _send_security_headers(self, *, csp: str, no_store: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy", csp)
        if no_store:
            self.send_header("Cache-Control", "no-store")

    def _check_host_header(self) -> bool:
        """Prevent DNS-rebinding attacks by verifying Host header resolves to loopback."""
        host_hdr = self.headers.get("Host")
        if not host_hdr:
            return True
        try:
            parsed = urlparse(f"http://{host_hdr}")
            _ = parsed.port
        except ValueError:
            self._send_json(
                {"success": False, "error": "Malformed Host header"}, status=400
            )
            return False
        if parsed.hostname in _ALLOWED_LOCAL_HOSTS:
            return True
        self._send_json(
            {"success": False, "error": "Untrusted Host header"}, status=403
        )
        return False

    def _check_request_size(self) -> bool:
        """Reject oversized or malformed Content-Length payloads on POST requests."""
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return True
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(
                {"success": False, "error": "Invalid Content-Length"}, status=400
            )
            return False
        if length < 0 or length > _MAX_POST_BODY_BYTES:
            self._send_json(
                {"success": False, "error": "Payload too large"}, status=413
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length <= 0:
            return {}
        try:
            raw = self.rfile.read(min(length, _MAX_POST_BODY_BYTES))
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _check_same_origin(self) -> bool:
        """Reject cross-site/cross-origin POST requests against localhost control endpoints."""
        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").lower().strip()
        if sec_fetch_site and sec_fetch_site not in (
            "same-origin",
            "same-site",
            "none",
        ):
            self._send_json(
                {"success": False, "error": "Cross-site request blocked"}, status=403
            )
            return False

        origin = self.headers.get("Origin") or self.headers.get("Referer")
        if origin:
            try:
                parsed = urlparse(origin)
            except ValueError:
                self._send_json(
                    {"success": False, "error": "Cross-origin request blocked"},
                    status=403,
                )
                return False
            if (
                parsed.scheme not in ("http", "https")
                or parsed.hostname not in _ALLOWED_LOCAL_HOSTS
            ):
                self._send_json(
                    {"success": False, "error": "Cross-origin request blocked"},
                    status=403,
                )
                return False

        path = self.path.split("?", 1)[0]
        raw_len = self.headers.get("Content-Length")
        has_body = bool(raw_len and raw_len.isdigit() and int(raw_len) > 0)
        if path in _JSON_BODY_POST_ROUTES and has_body:
            ctype = (
                (self.headers.get("Content-Type") or "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if ctype and ctype != "application/json":
                self._send_json(
                    {
                        "success": False,
                        "error": "Content-Type must be application/json",
                    },
                    status=415,
                )
                return False
        return True

    def _check_auth(self) -> bool:
        """Verify Bearer token when dashboard_auth_token is configured."""
        config = _get_config()
        expected = config.dashboard_auth_token or _AUTH_TOKEN
        if not expected:
            return True
        auth_header = self.headers.get("Authorization", "")
        if secrets.compare_digest(auth_header, f"Bearer {expected}"):
            return True
        self._send_json({"error": "Unauthorized"}, status=401)
        return False

    def _write_bytes_safe(self, data: bytes) -> None:
        try:
            self.wfile.write(data)
        except OSError as e:
            logger.debug(f"Client closed connection during HTTP response write: {e}")

    def _send_json(self, data: Any, status: int = 200) -> None:
        payload = json.dumps(data).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self._send_security_headers(
                csp="default-src 'none'; frame-ancestors 'none'", no_store=True
            )
            self.end_headers()
        except OSError:
            return
        self._write_bytes_safe(payload)

    def _render_html_bytes(self) -> tuple[bytes, str]:
        nonce = secrets.token_urlsafe(16)
        html = DASHBOARD_HTML.replace("{{CSP_NONCE}}", nonce)
        csp = (
            f"default-src 'none'; script-src 'nonce-{nonce}'; "
            f"style-src 'nonce-{nonce}'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        return html.encode("utf-8"), csp

    def _send_html(self, send_body: bool = True, status: int = 200) -> None:
        payload, csp = self._render_html_bytes()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self._send_security_headers(csp=csp, no_store=True)
            self.end_headers()
        except OSError:
            return
        if send_body:
            self._write_bytes_safe(payload)

    def _send_favicon(self, send_body: bool = True) -> None:
        try:
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(FAVICON_SVG)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self._send_security_headers(csp="default-src 'none'")
            self.end_headers()
        except OSError:
            return
        if send_body:
            self._write_bytes_safe(FAVICON_SVG)

    def _send_pac(self, send_body: bool = True) -> None:
        port_int = int(_PROXY.port)
        pac_script = (
            "function FindProxyForURL(url, host) {\n"
            "  if (\n"
            "    isPlainHostName(host) ||\n"
            '    dnsDomainIs(host, ".local") ||\n'
            '    shExpMatch(host, "localhost") ||\n'
            '    shExpMatch(host, "127.*") ||\n'
            '    shExpMatch(host, "[::1]*") ||\n'
            '    shExpMatch(host, "169.254.*") ||\n'
            '    isInNet(host, "127.0.0.0", "255.0.0.0")\n'
            "  ) {\n"
            '    return "DIRECT";\n'
            "  }\n"
            f'  return "PROXY 127.0.0.1:{port_int}; DIRECT";\n'
            "}\n"
        ).encode("utf-8")
        try:
            self.send_response(200)
            self.send_header(
                "Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(pac_script)))
            self._send_security_headers(
                csp="default-src 'none'; frame-ancestors 'none'", no_store=True
            )
            self.end_headers()
        except OSError:
            return
        if send_body:
            self._write_bytes_safe(pac_script)

    def do_GET(self) -> None:
        if not self._check_host_header():
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_html(send_body=True)
        elif path == "/favicon.ico":
            self._send_favicon(send_body=True)
        elif path == "/proxy.pac":
            self._send_pac(send_body=True)
        elif path == "/healthz":
            self._send_json({"status": "ok", "version": __version__})
        elif path == "/api/status":
            if not self._check_auth():
                return
            adapter = _get_adapter()
            canaries = get_canary_list()
            with _LOCK:
                last_scan = _STATE["last_scan"]
                last_insp = _STATE["last_inspection"]
            if last_scan is None:
                last_scan = refresh_protection_scan()
            blocker_snap = _get_blocker().snapshot()
            sys_metrics = get_system_metrics()
            with _LOCK:
                data = {
                    "platform": type(adapter).__name__,
                    "monitor_active": _MONITOR.is_running(),
                    "events_processed": _STATE["events_processed"],
                    "threats_neutralized": _STATE["threats_neutralized"],
                    "last_threat": _STATE["last_threat"],
                    "avg_mitigation_ms": _STATE["avg_mitigation_ms"],
                    "system": sys_metrics,
                    "canaries": canaries,
                    "incidents": _STATE["incidents"],
                    "protection_scan": last_scan,
                    "last_inspection": last_insp,
                    "blocker": blocker_snap,
                    "poll_cycles": _STATE["poll_cycles"],
                    "active_sockets": _STATE["active_sockets"],
                    "last_poll_time": _STATE["last_poll_time"],
                    "proxy": _PROXY.stats(),
                    "system_proxy": _get_sys_proxy().get_status(_PROXY.port),
                    "permissions": _get_permissions().snapshot(),
                }
            self._send_json(data)
        elif path == "/api/blocker/export":
            if not self._check_auth():
                return
            rules_txt = _get_blocker().export_rules_text().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header(
                "Content-Disposition",
                'attachment; filename="deceptenv_blocker_rules.txt"',
            )
            self.send_header("Content-Length", str(len(rules_txt)))
            self._send_security_headers(
                csp="default-src 'none'; frame-ancestors 'none'", no_store=True
            )
            self.end_headers()
            self.wfile.write(rules_txt)
        elif path == "/api/canaries":
            if not self._check_auth():
                return
            self._send_json(get_canary_list())
        elif path == "/api/incidents":
            if not self._check_auth():
                return
            with _LOCK:
                self._send_json(_STATE["incidents"])
        elif path == "/api/scan":
            if not self._check_auth():
                return
            scan = refresh_protection_scan()
            self._send_json({"success": True, "scan": scan})
        else:
            self.send_error(404, "Endpoint not found")

    def do_HEAD(self) -> None:
        if not self._check_host_header():
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_html(send_body=False)
        elif path == "/favicon.ico":
            self._send_favicon(send_body=False)
        elif path == "/proxy.pac":
            self._send_pac(send_body=False)
        elif path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_security_headers(
                csp="default-src 'none'; frame-ancestors 'none'", no_store=True
            )
            self.end_headers()
        elif path in ("/api/status", "/api/canaries", "/api/incidents", "/api/scan"):
            if not self._check_auth():
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_security_headers(
                csp="default-src 'none'; frame-ancestors 'none'", no_store=True
            )
            self.end_headers()
        else:
            self.send_error(404, "Endpoint not found")

    def do_POST(self) -> None:
        if (
            not self._check_host_header()
            or not self._check_auth()
            or not self._check_same_origin()
            or not self._check_request_size()
        ):
            return
        path = self.path.split("?", 1)[0]
        term_match = _TERMINATE_ROUTE_RE.match(path)

        if path == "/api/simulate":
            if not _SIM_LOCK.acquire(blocking=False):
                self._send_json(
                    {"success": False, "error": "Simulation already in progress."},
                    status=429,
                )
                return
            try:
                res = execute_attack_simulation()
                self._send_json(res)
            except Exception:
                logger.exception("Simulation execution failed")
                self._send_json(
                    {"success": False, "error": "Simulation failed internally."},
                    status=500,
                )
            finally:
                _SIM_LOCK.release()
        elif path == "/api/scan":
            try:
                scan = refresh_protection_scan()
                self._send_json({"success": True, "scan": scan})
            except Exception:
                logger.exception("Protection scan failed")
                self._send_json(
                    {"success": False, "error": "Protection scan failed."},
                    status=500,
                )
        elif path == "/api/monitor/start":
            ok = _MONITOR.start()
            refresh_protection_scan()
            self._send_json(
                {
                    "success": ok,
                    "monitor_active": ok,
                    "message": "Live canary monitor started (10ms polling).",
                }
            )
        elif path == "/api/monitor/stop":
            _MONITOR.stop()
            refresh_protection_scan()
            self._send_json(
                {
                    "success": True,
                    "monitor_active": False,
                    "message": "Live canary monitor paused.",
                }
            )
        elif path == "/api/incidents/clear":
            with _LOCK:
                _STATE["incidents"] = []
                _STATE["events_processed"] = 0
                _STATE["threats_neutralized"] = 0
                _STATE["last_threat"] = "None"
                _STATE["avg_mitigation_ms"] = 0.0
            self._send_json({"success": True, "message": "Incident log cleared."})
        elif path == "/api/inspect":
            self._handle_inspect()
        elif path == "/api/blocker/decide":
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            raw_id = body.get("id", "")
            raw_act = body.get("action", "")
            if not isinstance(raw_id, str) or not isinstance(raw_act, str):
                self._send_json(
                    {
                        "success": False,
                        "error": "Fields 'id' and 'action' must be strings.",
                    },
                    status=400,
                )
                return
            blocker = _get_blocker()
            res = blocker.decide(raw_id, raw_act)
            if res.get("success") and raw_act.lower() == "stop":
                blocker.refresh_stopped_ips(ttl_seconds=0.0)
                forensics = ForensicsExtractor(_get_config())
                enforce_ip_blocker_on_sockets(
                    blocker, _get_adapter(), ThreatMitigator(forensics)
                )
            self._send_json(res, status=200 if res.get("success") else 400)
        elif path == "/api/blocker/mode":
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            auto_block = body.get("auto_block", False)
            if not isinstance(auto_block, bool):
                self._send_json(
                    {
                        "success": False,
                        "error": "Field 'auto_block' must be a boolean.",
                    },
                    status=400,
                )
                return
            snap = _get_blocker().set_auto_block(auto_block)
            self._send_json({"success": True, "blocker": snap})
        elif path == "/api/blocker/clear":
            snap = _get_blocker().clear_all_rules()
            self._send_json({"success": True, "blocker": snap})
        elif path == "/api/proxy/test":
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            raw_host = body.get("host") if isinstance(body, dict) else None
            if raw_host is not None and not isinstance(raw_host, str):
                self._send_json(
                    {"success": False, "error": "Field 'host' must be a string."},
                    status=400,
                )
                return
            res = test_real_time_proxy_block(host=raw_host)
            err_code = (
                400 if "Invalid target host" in str(res.get("error", "")) else 500
            )
            self._send_json(res, status=200 if res.get("success") else err_code)
        elif path == "/api/permissions":
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            perms = _get_permissions()
            net_insp = body.get("network_inspection", perms.network_inspection)
            sys_ctrl = body.get("system_proxy_control", perms.system_proxy_control)
            br_iso = body.get("browser_isolation", perms.browser_isolation)
            if not all(isinstance(val, bool) for val in (net_insp, sys_ctrl, br_iso)):
                self._send_json(
                    {
                        "success": False,
                        "error": "Permission fields must be booleans.",
                    },
                    status=400,
                )
                return
            snap = perms.update(
                network_inspection=net_insp,
                system_proxy_control=sys_ctrl,
                browser_isolation=br_iso,
            )
            scan = refresh_protection_scan()
            self._send_json(
                {
                    "success": True,
                    "permissions": snap,
                    "protection_scan": scan,
                }
            )
        elif path == "/api/proxy/system":
            global _CONNECTED_SYS_PROXY
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            action = str(body.get("action", "")).lower().strip()
            if action not in ("connect", "disconnect"):
                self._send_json(
                    {
                        "success": False,
                        "error": "Field 'action' must be 'connect' or 'disconnect'.",
                    },
                    status=400,
                )
                return
            allow_gui = bool(body.get("allow_gui_prompt", True))
            grant_perm = bool(body.get("grant_permission", False))
            perms = _get_permissions()
            sys_proxy = _get_sys_proxy()
            if action == "connect":
                if (
                    perms.configured
                    and not perms.system_proxy_control
                    and not grant_perm
                ):
                    self._send_json(
                        {
                            "success": False,
                            "requires_permission": True,
                            "permissions": perms.snapshot(),
                            "error": "OS System Proxy permission is currently disabled. Grant OS proxy permission first.",
                        },
                        status=403,
                    )
                    return
                if not perms.configured or grant_perm:
                    perms.update(
                        network_inspection=perms.network_inspection,
                        system_proxy_control=True,
                        browser_isolation=perms.browser_isolation,
                    )
                if not _PROXY.is_running():
                    _PROXY.start()
                res = sys_proxy.connect(
                    proxy_port=_PROXY.port, allow_gui_prompt=allow_gui
                )
                with _CACHE_LOCK:
                    if res.get("success"):
                        _CONNECTED_SYS_PROXY = True
            else:
                res = sys_proxy.disconnect(
                    proxy_port=_PROXY.port, allow_gui_prompt=allow_gui
                )
                with _CACHE_LOCK:
                    if res.get("success"):
                        _CONNECTED_SYS_PROXY = False
            refresh_protection_scan()
            if "system_proxy" not in res:
                res["system_proxy"] = sys_proxy.get_status(_PROXY.port)
            res["permissions"] = perms.snapshot()
            status_code = 200 if res.get("success") else 400
            self._send_json(res, status=status_code)
        elif path == "/api/browser/launch":
            body = self._read_json_body()
            if body is None:
                self._send_json(
                    {"success": False, "error": "Invalid JSON body."}, status=400
                )
                return
            raw_browser = body.get("browser", "auto")
            if not isinstance(raw_browser, str):
                self._send_json(
                    {"success": False, "error": "Field 'browser' must be a string."},
                    status=400,
                )
                return
            perms = _get_permissions()
            if (
                perms.configured
                and not perms.browser_isolation
                and not bool(body.get("grant_permission", False))
            ):
                self._send_json(
                    {
                        "success": False,
                        "requires_permission": True,
                        "error": "Isolated browser launch is disabled in Security Preferences.",
                    },
                    status=403,
                )
                return
            if not _PROXY.is_running():
                if not _PROXY.start():
                    self._send_json(
                        {"success": False, "error": "Filter proxy failed to start."},
                        status=500,
                    )
                    return
            cfg = _get_config()
            srv = getattr(self, "server", None)
            srv_port = getattr(srv, "server_port", 8080)
            res = launch_protected_browser(
                proxy_port=_PROXY.port,
                dashboard_url=f"http://127.0.0.1:{srv_port}",
                profile_base_dir=cfg.canary_directory,
                browser=raw_browser,
            )
            self._send_json(res, status=200 if res.get("success") else 400)
        elif term_match is not None:
            res = terminate_frozen_threat(int(term_match.group(1)))
            self._send_json(res, status=200 if res.get("success") else 400)
        elif path == "/api/init":
            try:
                with _MONITOR.pause_during():
                    config = _get_config()
                    registry = CanaryRegistry()
                    deployed = deploy_all_canaries(
                        config.canary_directory, registry=registry
                    )
                refresh_protection_scan()
                self._send_json(
                    {
                        "success": True,
                        "message": f"Deployed {len(deployed)} canaries successfully.",
                    }
                )
            except Exception:
                logger.exception("Canary deployment failed")
                self._send_json(
                    {"success": False, "error": "Canary deployment failed."},
                    status=500,
                )
        elif path == "/api/clean":
            try:
                with _MONITOR.pause_during():
                    config = _get_config()
                    count = clean_all_canaries(config.canary_directory)
                    with _LOCK:
                        _HASH_CACHE.clear()
                refresh_protection_scan()
                self._send_json(
                    {
                        "success": True,
                        "message": f"Successfully unlinked {count} decoys.",
                    }
                )
            except Exception:
                logger.exception("Clean operation failed")
                self._send_json(
                    {"success": False, "error": "Failed to clean decoys."},
                    status=500,
                )
        else:
            self.send_error(404, "Action not found")

    def _handle_inspect(self) -> None:
        body = self._read_json_body()
        if body is None:
            self._send_json(
                {"success": False, "error": "Invalid JSON body."}, status=400
            )
            return
        blocker = _get_blocker()
        if body.get("scan_codebase"):
            cfg = _get_config()
            ws_root = (
                cfg.canary_directory.parent
                if cfg.canary_directory.name == ".deceptenv_canaries"
                else cfg.canary_directory
            )
            hits = scan_codebase_for_collectors(ws_root)
            decision = None
            for h in hits:
                decision = blocker.register_detection(
                    target=h["file"],
                    ips=[],
                    data_types=sorted({f["data_type"] for f in h["findings"]}),
                    findings=h["findings"],
                    source="codebase_scan",
                )
            self._send_json(
                {
                    "success": True,
                    "codebase_hits": hits,
                    "decision": decision,
                    "blocker": blocker.snapshot(),
                    "message": (
                        f"Found {len(hits)} file(s) with trackers/collectors."
                        if hits
                        else "Codebase safe — zero location, IP, or script injection collectors found."
                    ),
                }
            )
            return

        raw_url_val = body.get("url", "")
        raw_code_val = body.get("code", "")
        if raw_url_val is not None and not isinstance(raw_url_val, str):
            self._send_json(
                {"success": False, "error": "Field 'url' must be a string."}, status=400
            )
            return
        if raw_code_val is not None and not isinstance(raw_code_val, str):
            self._send_json(
                {"success": False, "error": "Field 'code' must be a string."},
                status=400,
            )
            return
        raw_url = raw_url_val or ""
        raw_code = raw_code_val or None
        allow_net = _get_permissions().network_inspection
        try:
            report = inspect_website_target(
                raw_url, code_snippet=raw_code, allow_network=allow_net
            )
        except ValueError as e:
            self._send_json({"success": False, "error": str(e)}, status=400)
            return
        with _LOCK:
            _STATE["last_inspection"] = report

        severe = [f for f in report["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
        decision = None
        if severe:
            decision = blocker.register_detection(
                target=report["hostname"],
                ips=report["resolved_ips"],
                data_types=report["collected_data_types"],
                findings=severe,
                source="website_scan",
            )
            if decision["action"] == "STOPPED":
                forensics = ForensicsExtractor(_get_config())
                enforce_ip_blocker_on_sockets(
                    blocker, _get_adapter(), ThreatMitigator(forensics)
                )
        self._send_json(
            {
                "success": True,
                "report": report,
                "decision": decision,
                "blocker": blocker.snapshot(),
            }
        )

    def log_message(self, format: str, *args: Any) -> None:
        return


def start_server(
    port: int = 8080,
    proxy_port: int = 8888,
    *,
    connect_system_proxy: bool = False,
) -> None:
    """Launch the web dashboard, background CanaryMonitor, and local FilterProxyController."""
    global _CONNECTED_SYS_PROXY
    cfg = _get_config()
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=getattr(logging, cfg.log_threshold, logging.WARNING),
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )

    _PROXY.port = proxy_port
    _PROXY.blocked_ports = frozenset({port, proxy_port})
    _MONITOR.start()
    _PROXY.start()
    _PROXY.blocked_ports = frozenset({port, _PROXY.port})

    if connect_system_proxy:
        conn_res = _get_sys_proxy().connect(
            proxy_port=_PROXY.port, allow_gui_prompt=True
        )
        with _CACHE_LOCK:
            _CONNECTED_SYS_PROXY = bool(conn_res.get("success"))
        if conn_res.get("success"):
            print(f"[*] {conn_res.get('message', 'OS system proxy connected.')}")
        else:
            print(f"[!] System proxy connection note: {conn_res.get('error', '')}")

    refresh_protection_scan()

    server = _DashboardHTTPServer(("127.0.0.1", port), DashboardHandler)

    if threading.current_thread() is threading.main_thread():

        def _handle_sigterm(_signum: int, _frame: Any) -> None:
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, _handle_sigterm)

    print(f"[*] DeceptEnv Web Dashboard running at: http://localhost:{port}")
    print(
        f"[*] DeceptEnv Real-Time Filter Proxy running at: http://127.0.0.1:{_PROXY.port} (PAC: http://127.0.0.1:{port}/proxy.pac)"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down Web Dashboard.")
    finally:
        _restore_sys_proxy_if_owned()
        _PROXY.stop()
        _MONITOR.stop()
        server.server_close()


if __name__ == "__main__":
    start_server(8080)
