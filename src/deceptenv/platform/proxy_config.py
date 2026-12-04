"""Cross-platform OS system proxy & protected browser integration for real-time filtering."""

from __future__ import annotations

import importlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess  # noqa: S404
import sys
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")
_SAFE_PROXY_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_SUPPORTED_BROWSER_IDS = frozenset(
    {"auto", "chrome", "firefox", "brave", "edge", "chromium"}
)
_BYPASS_DOMAINS = ("localhost", "127.0.0.1", "::1", "*.local", "169.254/16")

_MACOS_BROWSERS: tuple[tuple[str, str, str, str], ...] = (
    (
        "chrome",
        "Google Chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "chromium",
    ),
    (
        "chrome",
        "Google Chrome",
        "~/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "chromium",
    ),
    (
        "firefox",
        "Firefox",
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        "firefox",
    ),
    (
        "firefox",
        "Firefox",
        "~/Applications/Firefox.app/Contents/MacOS/firefox",
        "firefox",
    ),
    (
        "firefox",
        "Firefox Developer Edition",
        "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
        "firefox",
    ),
    (
        "firefox",
        "Firefox Nightly",
        "/Applications/Firefox Nightly.app/Contents/MacOS/firefox",
        "firefox",
    ),
    (
        "brave",
        "Brave Browser",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "chromium",
    ),
    (
        "edge",
        "Microsoft Edge",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "chromium",
    ),
    (
        "chromium",
        "Chromium",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "chromium",
    ),
)

_LINUX_BROWSER_BINS: tuple[tuple[str, str, str, str], ...] = (
    ("chrome", "Google Chrome", "google-chrome", "chromium"),
    ("firefox", "Firefox", "firefox", "firefox"),
    ("firefox", "Firefox ESR", "firefox-esr", "firefox"),
    ("chromium", "Chromium", "chromium", "chromium"),
    ("chromium", "Chromium", "chromium-browser", "chromium"),
    ("brave", "Brave Browser", "brave-browser", "chromium"),
    ("edge", "Microsoft Edge", "microsoft-edge", "chromium"),
)


def _is_auth_sandbox_error(text: str) -> bool:
    """Detect macOS Security.framework AuthorizationCreate() -60008 sandbox denial."""
    low = text.lower()
    return ("authorizationcreate" in low and "-60008" in low) or "-60008" in low


def _load_json_state(path: Path | None) -> dict[str, Any] | None:
    """Read an owner-verified, symlink-free, bounded JSON state file safely."""
    if path is None:
        return None
    try:
        if path.is_symlink() or not path.exists():
            return None
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            return None
        if os.name == "posix" and (
            st.st_uid != os.getuid() or (st.st_mode & 0o002) != 0
        ):
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _save_json_state(path: Path | None, data: dict[str, Any], *, prefix: str) -> None:
    """Persist JSON state atomically with owner-only 0o600 permissions, refusing symlinks."""
    if path is None:
        return
    tmp_path: Path | None = None
    try:
        if path.is_symlink():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=prefix,
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            os.chmod(tmp_path, 0o600)
            tf.write(json.dumps(data, indent=2))
            tf.flush()
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as e:
        logger.debug(f"Could not save state to {path}: {e}")
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _run_cmd(args: list[str], timeout_s: float = 6.0) -> tuple[int, str, str]:
    """Execute a validated argv list safely without invoking a shell."""
    try:
        res = subprocess.run(  # noqa: S603
            args,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)


def find_supported_browsers() -> list[dict[str, str]]:
    """Detect all installed Chromium and Firefox browsers supporting isolated proxy profiles."""
    found_list: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    if sys.platform == "darwin":
        for bid, name, raw_exe, engine in _MACOS_BROWSERS:
            if bid in seen_ids:
                continue
            exe_path = Path(raw_exe).expanduser()
            if exe_path.is_file():
                seen_ids.add(bid)
                found_list.append(
                    {
                        "id": bid,
                        "name": name,
                        "executable": str(exe_path),
                        "engine": engine,
                    }
                )
        return found_list

    if sys.platform == "win32":
        pf = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        pf86 = Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))
        local = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Public"))
        candidates = (
            (
                "chrome",
                "Google Chrome",
                pf / "Google" / "Chrome" / "Application" / "chrome.exe",
                "chromium",
            ),
            (
                "chrome",
                "Google Chrome",
                pf86 / "Google" / "Chrome" / "Application" / "chrome.exe",
                "chromium",
            ),
            ("firefox", "Firefox", pf / "Mozilla Firefox" / "firefox.exe", "firefox"),
            ("firefox", "Firefox", pf86 / "Mozilla Firefox" / "firefox.exe", "firefox"),
            (
                "firefox",
                "Firefox",
                local / "Mozilla Firefox" / "firefox.exe",
                "firefox",
            ),
            (
                "edge",
                "Microsoft Edge",
                pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                "chromium",
            ),
            (
                "edge",
                "Microsoft Edge",
                pf / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                "chromium",
            ),
            (
                "brave",
                "Brave Browser",
                pf / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
                "chromium",
            ),
        )
        for bid, name, exe_path, engine in candidates:
            if bid not in seen_ids and exe_path.is_file():
                seen_ids.add(bid)
                found_list.append(
                    {
                        "id": bid,
                        "name": name,
                        "executable": str(exe_path),
                        "engine": engine,
                    }
                )
        return found_list

    for bid, name, bin_name, engine in _LINUX_BROWSER_BINS:
        if bid in seen_ids:
            continue
        found = shutil.which(bin_name)
        if found:
            seen_ids.add(bid)
            found_list.append(
                {
                    "id": bid,
                    "name": name,
                    "executable": found,
                    "engine": engine,
                }
            )
    return found_list


def find_supported_browser(browser_id: str | None = None) -> tuple[str, str] | None:
    """Detect an installed Chromium or Firefox browser matching optional browser_id."""
    browsers = find_supported_browsers()
    if not browsers:
        return None
    req = (browser_id or "").lower().strip()
    if req and req != "auto":
        for entry in browsers:
            if entry["id"] == req or entry["engine"] == req:
                return entry["name"], entry["executable"]
        return None
    first = browsers[0]
    return first["name"], first["executable"]


def _write_firefox_user_js(
    profile_dir: Path, *, proxy_host: str, proxy_port: int
) -> bool:
    """Atomically write a restrictive Firefox user.js enforcing local filter proxy + disabling DoH."""
    if not _SAFE_PROXY_HOST_RE.fullmatch(proxy_host):
        return False
    user_js = profile_dir / "user.js"
    if user_js.is_symlink():
        return False
    prefs = "\n".join(
        [
            "// Managed by DeceptEnv - isolated Firefox session proxy",
            'user_pref("network.proxy.type", 1);',
            f'user_pref("network.proxy.http", "{proxy_host}");',
            f'user_pref("network.proxy.http_port", {int(proxy_port)});',
            f'user_pref("network.proxy.ssl", "{proxy_host}");',
            f'user_pref("network.proxy.ssl_port", {int(proxy_port)});',
            'user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1, ::1, *.local");',
            'user_pref("network.proxy.share_proxy_settings", false);',
            'user_pref("network.proxy.allow_hijacking_localhost", false);',
            'user_pref("network.trr.mode", 5);',
            "",
        ]
    )
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=profile_dir,
            prefix=".tmp_user_js_",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            os.chmod(tmp_path, 0o600)
            tf.write(prefs)
            tf.flush()
        os.replace(tmp_path, user_js)
        tmp_path = None
        return True
    except OSError:
        return False
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def launch_protected_browser(
    *,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8888,
    dashboard_url: str = "http://127.0.0.1:8080",
    profile_base_dir: Path,
    browser: str = "auto",
) -> dict[str, Any]:
    """Launch an isolated Chrome or Firefox window routed strictly through DeceptEnv's real-time proxy."""
    if proxy_port < 1 or proxy_port > 65535:
        return {"success": False, "error": "Invalid proxy port."}
    if not _SAFE_PROXY_HOST_RE.fullmatch(proxy_host):
        return {"success": False, "error": "Invalid proxy host."}

    req_browser = browser.lower().strip() or "auto"
    if req_browser not in _SUPPORTED_BROWSER_IDS:
        return {
            "success": False,
            "error": "Unsupported browser selector (choose auto, chrome, firefox, brave, edge, or chromium).",
        }

    chosen = find_supported_browser(None if req_browser == "auto" else req_browser)
    if chosen is None:
        if req_browser == "firefox":
            return {
                "success": False,
                "error": (
                    "Firefox was not found on this system. Install Mozilla Firefox "
                    "or use 'Launch Protected Chrome' instead."
                ),
            }
        return {
            "success": False,
            "error": (
                "No Chrome/Firefox/Brave/Edge browser detected. "
                f"Point your browser HTTP/HTTPS proxy to {proxy_host}:{proxy_port} manually."
            ),
        }

    name, exe_path = chosen
    is_firefox = req_browser == "firefox" or "firefox" in Path(exe_path).name.lower()
    profile_folder = (
        "protected_firefox_profile" if is_firefox else "protected_browser_profile"
    )
    raw_profile_dir = profile_base_dir / profile_folder
    if profile_base_dir.is_symlink() or raw_profile_dir.is_symlink():
        return {
            "success": False,
            "error": "Refusing symlinked browser profile directory.",
        }
    profile_dir = raw_profile_dir.resolve()
    profile_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(profile_dir, 0o700)
        except OSError:
            pass

    if is_firefox:
        if not _write_firefox_user_js(
            profile_dir, proxy_host=proxy_host, proxy_port=int(proxy_port)
        ):
            return {
                "success": False,
                "error": "Refused symlinked or unwritable Firefox user.js preferences.",
            }
        cmd = [
            exe_path,
            "-no-remote",
            "-profile",
            str(profile_dir),
            dashboard_url,
        ]
    else:
        cmd = [
            exe_path,
            f"--proxy-server=http://{proxy_host}:{int(proxy_port)}",
            "--proxy-bypass-list=localhost;127.0.0.1;[::1]",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            dashboard_url,
        ]

    try:
        subprocess.Popen(  # noqa: S603
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=(os.name == "posix"),
        )
    except OSError as e:
        return {"success": False, "error": f"Failed launching {name}: {e}"}

    return {
        "success": True,
        "browser": name,
        "engine": "firefox" if is_firefox else "chromium",
        "proxy": f"{proxy_host}:{int(proxy_port)}",
        "message": (
            f"Launched isolated {name} window routed through {proxy_host}:{proxy_port}. "
            "Every website and tracker opened in that window is filtered live."
        ),
    }


class NetworkSecurityPermissions:
    """Stores explicit user consent for outbound URL inspection, OS proxy setup, and browser isolation."""

    def __init__(self, state_path: Path | None = None) -> None:
        self.state_path = state_path
        self.configured: bool = False
        self.network_inspection: bool = True
        self.system_proxy_control: bool = False
        self.browser_isolation: bool = True
        self.updated_at: str = ""
        self._load()

    def _load(self) -> None:
        data = _load_json_state(self.state_path)
        if not data:
            return
        self.configured = bool(data.get("configured", False))
        self.network_inspection = bool(data.get("network_inspection", True))
        self.system_proxy_control = bool(data.get("system_proxy_control", False))
        self.browser_isolation = bool(data.get("browser_isolation", True))
        self.updated_at = str(data.get("updated_at", ""))

    def update(
        self,
        *,
        network_inspection: bool,
        system_proxy_control: bool,
        browser_isolation: bool,
    ) -> dict[str, Any]:
        """Persist explicit user permission choices for network & OS security operations."""
        import time

        self.configured = True
        self.network_inspection = bool(network_inspection)
        self.system_proxy_control = bool(system_proxy_control)
        self.browser_isolation = bool(browser_isolation)
        self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
        _save_json_state(
            self.state_path,
            {
                "configured": self.configured,
                "network_inspection": self.network_inspection,
                "system_proxy_control": self.system_proxy_control,
                "browser_isolation": self.browser_isolation,
                "updated_at": self.updated_at,
            },
            prefix=".tmp_perms_",
        )
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        """Return current user network/security consent state."""
        if not self.configured:
            mode = "pending_consent"
        elif self.network_inspection or self.system_proxy_control:
            mode = "full_protection"
        else:
            mode = "local_only"
        return {
            "configured": self.configured,
            "network_inspection": self.network_inspection,
            "system_proxy_control": self.system_proxy_control,
            "browser_isolation": self.browser_isolation,
            "mode": mode,
            "updated_at": self.updated_at,
        }


def _parse_scutil_proxy(raw: str) -> dict[str, Any]:
    """Parse key: value lines from `scutil --proxy` output safely."""
    parsed: dict[str, Any] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k in ("HTTPEnable", "HTTPSEnable", "HTTPPort", "HTTPSPort"):
            try:
                parsed[k] = int(v)
            except ValueError:
                parsed[k] = 0
        elif k in ("HTTPProxy", "HTTPSProxy"):
            parsed[k] = v
    return parsed


def _parse_networksetup_proxy(raw: str) -> dict[str, Any]:
    info: dict[str, Any] = {"enabled": False, "server": "", "port": 0}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "enabled":
            info["enabled"] = val.lower() == "yes"
        elif kl == "server":
            info["server"] = val
        elif kl == "port":
            try:
                info["port"] = int(val)
            except ValueError:
                info["port"] = 0
    return info


class SystemProxyManager:
    """Connects and cleanly restores OS-wide HTTP/HTTPS proxy routing to DeceptEnv."""

    def __init__(self, state_path: Path | None = None) -> None:
        self.state_path = state_path

    def _load_backup(self) -> dict[str, Any] | None:
        return _load_json_state(self.state_path)

    def _save_backup(self, data: dict[str, Any]) -> None:
        _save_json_state(self.state_path, data, prefix=".tmp_sysproxy_")

    def _clear_backup(self) -> None:
        if self.state_path is None:
            return
        try:
            if not self.state_path.is_symlink():
                self.state_path.unlink(missing_ok=True)
        except OSError:
            pass

    @staticmethod
    def _detect_macos_service_diag() -> tuple[str | None, bool]:
        """Detect active macOS network service plus whether AuthorizationCreate -60008 blocked networksetup."""
        ns_bin = shutil.which("networksetup")
        if not ns_bin:
            return None, False
        rc, out, err = _run_cmd([ns_bin, "-listallnetworkservices"])
        combined = f"{out}\n{err}"
        if rc != 0 or _is_auth_sandbox_error(combined):
            if _is_auth_sandbox_error(combined):
                return "Wi-Fi", True
            return None, False
        services = [
            ln.strip()
            for ln in out.splitlines()
            if ln.strip()
            and not ln.startswith("An asterisk")
            and not ln.startswith("*")
            and _SAFE_SERVICE_RE.fullmatch(ln.strip())
        ]
        if "Wi-Fi" in services:
            return "Wi-Fi", False
        for preferred in ("Ethernet", "USB 10/100/1000 LAN"):
            if preferred in services:
                return preferred, False
        return (services[0], False) if services else (None, False)

    @staticmethod
    def _detect_macos_service() -> str | None:
        service, _ = SystemProxyManager._detect_macos_service_diag()
        return service

    def get_status(self, proxy_port: int = 8888) -> dict[str, Any]:
        """Inspect live OS-wide proxy settings, AuthorizationCreate status, and browser availability."""
        browsers = find_supported_browsers()
        browser_ids = [b["id"] for b in browsers]
        browser_name = browsers[0]["name"] if browsers else None
        chrome_avail = any(b["engine"] == "chromium" for b in browsers)
        firefox_avail = any(b["id"] == "firefox" for b in browsers)
        backup_active = self._load_backup() is not None

        if sys.platform == "darwin":
            sc_bin = shutil.which("scutil")
            parsed: dict[str, Any] = {}
            if sc_bin:
                rc, out, _ = _run_cmd([sc_bin, "--proxy"])
                if rc == 0:
                    parsed = _parse_scutil_proxy(out)
            http_on = (
                parsed.get("HTTPEnable") == 1
                and parsed.get("HTTPProxy") == "127.0.0.1"
                and parsed.get("HTTPPort") == proxy_port
            )
            https_on = (
                parsed.get("HTTPSEnable") == 1
                and parsed.get("HTTPSProxy") == "127.0.0.1"
                and parsed.get("HTTPSPort") == proxy_port
            )
            detected_service, auth_sandbox_blocked = self._detect_macos_service_diag()
            service = detected_service or "Wi-Fi"

            lc_bin = shutil.which("launchctl")
            env_wired = False
            if lc_bin:
                _, lc_out, _ = _run_cmd([lc_bin, "getenv", "HTTPS_PROXY"])
                env_wired = lc_out.strip() == f"http://127.0.0.1:{proxy_port}"

            connected = bool(http_on and https_on)
            if connected:
                preflight = (
                    f"OS System Proxy CONNECTED ({service} -> 127.0.0.1:{proxy_port}). "
                    "Safari, Chrome, Firefox, and apps enforce STOPPED rules."
                )
            elif auth_sandbox_blocked:
                preflight = (
                    "Shell/IDE sandbox denied macOS AuthorizationCreate() (-60008). "
                    "Isolated Chrome/Firefox work zero-auth; run 'deceptenv connect-proxy' in macOS Terminal.app to wire Wi-Fi proxy."
                )
            else:
                preflight = f"OS Wi-Fi proxy disconnected. Launch isolated Chrome/Firefox (zero password) or connect OS Proxy (127.0.0.1:{proxy_port})."

            return {
                "platform": "darwin",
                "connected": connected,
                "env_wired": env_wired,
                "service": service,
                "proxy_port": proxy_port,
                "browser_available": browser_name,
                "chrome_available": chrome_avail,
                "firefox_available": firefox_avail,
                "available_browsers": browser_ids,
                "auth_sandbox_blocked": auth_sandbox_blocked,
                "preflight_note": preflight,
                "backup_exists": backup_active,
            }

        if sys.platform == "win32":
            connected = False
            try:
                winreg: Any = importlib.import_module("winreg")

                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                ) as key:
                    enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                    server, _ = winreg.QueryValueEx(key, "ProxyServer")
                    connected = int(enabled) == 1 and f"127.0.0.1:{proxy_port}" in str(
                        server
                    )
            except OSError:
                connected = False
            return {
                "platform": "win32",
                "connected": connected,
                "env_wired": connected,
                "service": "Windows HKCU Internet Settings",
                "proxy_port": proxy_port,
                "browser_available": browser_name,
                "chrome_available": chrome_avail,
                "firefox_available": firefox_avail,
                "available_browsers": browser_ids,
                "auth_sandbox_blocked": False,
                "preflight_note": (
                    f"Windows proxy connected (127.0.0.1:{proxy_port})."
                    if connected
                    else "Launch isolated Chrome/Firefox or connect Windows user proxy."
                ),
                "backup_exists": backup_active,
            }

        gset = shutil.which("gsettings")
        connected = False
        if gset:
            rc, mode_out, _ = _run_cmd([gset, "get", "org.gnome.system.proxy", "mode"])
            rc2, host_out, _ = _run_cmd(
                [gset, "get", "org.gnome.system.proxy.https", "host"]
            )
            rc3, port_out, _ = _run_cmd(
                [gset, "get", "org.gnome.system.proxy.https", "port"]
            )
            connected = (
                rc == 0
                and rc2 == 0
                and rc3 == 0
                and mode_out.strip("'") == "manual"
                and host_out.strip("'") == "127.0.0.1"
                and port_out.strip() == str(proxy_port)
            )
        return {
            "platform": sys.platform,
            "connected": connected,
            "env_wired": False,
            "service": "GNOME Proxy" if gset else "POSIX",
            "proxy_port": proxy_port,
            "browser_available": browser_name,
            "chrome_available": chrome_avail,
            "firefox_available": firefox_avail,
            "available_browsers": browser_ids,
            "auth_sandbox_blocked": False,
            "preflight_note": (
                f"GNOME system proxy connected (127.0.0.1:{proxy_port})."
                if connected
                else "Launch isolated Chrome/Firefox or connect GNOME system proxy."
            ),
            "backup_exists": backup_active,
        }

    def connect(
        self, proxy_port: int = 8888, *, allow_gui_prompt: bool = True
    ) -> dict[str, Any]:
        """Enable OS-wide HTTP/HTTPS proxy routing through DeceptEnv with safe backup."""
        if proxy_port < 1 or proxy_port > 65535:
            return {"success": False, "error": "Invalid proxy port."}

        port_int = int(proxy_port)
        if sys.platform == "darwin":
            return self._connect_macos(port_int, allow_gui_prompt=allow_gui_prompt)
        if sys.platform == "win32":
            return self._connect_windows(port_int)
        return self._connect_linux(port_int)

    def _connect_macos(
        self, port_int: int, *, allow_gui_prompt: bool
    ) -> dict[str, Any]:
        ns_bin = shutil.which("networksetup")
        if not ns_bin:
            return {"success": False, "error": "networksetup not found on macOS."}
        service, auth_sandbox_blocked = self._detect_macos_service_diag()
        if not service or not _SAFE_SERVICE_RE.fullmatch(service):
            return {
                "success": False,
                "auth_sandbox_blocked": auth_sandbox_blocked,
                "error": "No active macOS network service found.",
            }

        rc_w, w_raw, err_w = _run_cmd([ns_bin, "-getwebproxy", service])
        rc_s, s_raw, err_s = _run_cmd([ns_bin, "-getsecurewebproxy", service])
        if _is_auth_sandbox_error(f"{w_raw}\n{err_w}\n{s_raw}\n{err_s}"):
            auth_sandbox_blocked = True
        prev_web = _parse_networksetup_proxy(w_raw if rc_w == 0 else "")
        prev_sec = _parse_networksetup_proxy(s_raw if rc_s == 0 else "")
        saved_fresh_backup = False
        if self._load_backup() is None:
            self._save_backup(
                {
                    "platform": "darwin",
                    "service": service,
                    "web": prev_web,
                    "sec": prev_sec,
                }
            )
            saved_fresh_backup = True

        def _set_launchctl_env(enable: bool) -> None:
            lc_bin = shutil.which("launchctl")
            if not lc_bin:
                return
            proxy_url = f"http://127.0.0.1:{port_int}"
            for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                if enable:
                    _run_cmd([lc_bin, "setenv", var, proxy_url])
                else:
                    _run_cmd([lc_bin, "unsetenv", var])

        cmds: list[list[str]] = [
            [ns_bin, "-setwebproxy", service, "127.0.0.1", str(port_int)],
            [ns_bin, "-setsecurewebproxy", service, "127.0.0.1", str(port_int)],
            [ns_bin, "-setwebproxystate", service, "on"],
            [ns_bin, "-setsecurewebproxystate", service, "on"],
            [ns_bin, "-setproxybypassdomains", service, *_BYPASS_DOMAINS],
        ]
        failed_err = ""
        for argv in cmds:
            rc, out_c, err = _run_cmd(argv)
            if rc != 0:
                failed_err = err or out_c or "Authorization required"
                if _is_auth_sandbox_error(f"{out_c}\n{err}"):
                    auth_sandbox_blocked = True
                break

        if not failed_err:
            _set_launchctl_env(True)
            return {
                "success": True,
                "system_proxy": self.get_status(port_int),
                "message": (
                    f"Connected macOS {service} proxy -> 127.0.0.1:{port_int}. "
                    "Safari, Chrome, Firefox, and apps now enforce DeceptEnv blocks."
                ),
            }

        if allow_gui_prompt and not auth_sandbox_blocked:
            osa_bin = shutil.which("osascript")
            if osa_bin:
                # Strictly constant-derived shell command (service validated by _SAFE_SERVICE_RE)
                shell_cmd = (
                    f"networksetup -setwebproxy '{service}' 127.0.0.1 {port_int} && "
                    f"networksetup -setsecurewebproxy '{service}' 127.0.0.1 {port_int} && "
                    f"networksetup -setwebproxystate '{service}' on && "
                    f"networksetup -setsecurewebproxystate '{service}' on && "
                    f"networksetup -setproxybypassdomains '{service}' localhost 127.0.0.1 ::1 '*.local' 169.254/16"
                )
                escaped = shell_cmd.replace('"', '\\"')
                rc_osa, out_osa, err_osa = _run_cmd(
                    [
                        osa_bin,
                        "-e",
                        f'do shell script "{escaped}" with administrator privileges',
                    ],
                    timeout_s=30.0,
                )
                if rc_osa == 0:
                    _set_launchctl_env(True)
                    return {
                        "success": True,
                        "system_proxy": self.get_status(port_int),
                        "message": (
                            f"Connected macOS {service} proxy -> 127.0.0.1:{port_int}. "
                            "Safari, Chrome, Firefox, and apps now enforce DeceptEnv blocks."
                        ),
                    }
                if _is_auth_sandbox_error(f"{out_osa}\n{err_osa}"):
                    auth_sandbox_blocked = True
                failed_err = err_osa or out_osa or failed_err

        _set_launchctl_env(False)
        if saved_fresh_backup:
            self._clear_backup()
        if auth_sandbox_blocked:
            err_msg = (
                f"macOS blocked networksetup inside this restricted shell (AuthorizationCreate() failed: -60008). "
                "Use 'Launch Protected Chrome' or 'Launch Protected Firefox' (zero auth needed), "
                "or run 'deceptenv connect-proxy' from macOS Terminal.app / set Wi-Fi Proxy to 127.0.0.1:"
                f"{port_int} in System Settings."
            )
            err_code = "MACOS_AUTH_SANDBOX_60008"
        else:
            err_msg = (
                f"macOS blocked automatic System Proxy change ({failed_err}). "
                "Use 'Launch Protected Chrome' or 'Launch Protected Firefox' (zero password) "
                f"or set Wi-Fi Web/Secure Web Proxy to 127.0.0.1:{port_int}."
            )
            err_code = "MACOS_AUTH_REQUIRED"
        return {
            "success": False,
            "requires_auth": True,
            "auth_sandbox_blocked": auth_sandbox_blocked,
            "error_code": err_code,
            "system_proxy": self.get_status(port_int),
            "error": err_msg,
        }

    def _connect_windows(self, port_int: int) -> dict[str, Any]:
        if sys.platform != "win32":
            return {"success": False, "error": "Windows proxy only supported on win32."}
        try:
            winreg: Any = importlib.import_module("winreg")

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_ALL_ACCESS
            ) as key:
                try:
                    prev_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except OSError:
                    prev_enable = 0
                try:
                    prev_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except OSError:
                    prev_server = ""
                if self._load_backup() is None:
                    self._save_backup(
                        {
                            "platform": "win32",
                            "enable": int(prev_enable),
                            "server": str(prev_server),
                        }
                    )
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(
                    key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port_int}"
                )
                winreg.SetValueEx(
                    key,
                    "ProxyOverride",
                    0,
                    winreg.REG_SZ,
                    "localhost;127.0.0.1;*.local;<local>",
                )
            try:
                import ctypes

                windll: Any = getattr(ctypes, "windll", None)
                if windll is not None:
                    windll.wininet.InternetSetOptionW(0, 39, 0, 0)
                    windll.wininet.InternetSetOptionW(0, 37, 0, 0)
            except OSError:
                pass
            return {
                "success": True,
                "system_proxy": self.get_status(port_int),
                "message": f"Connected Windows per-user proxy -> 127.0.0.1:{port_int}.",
            }
        except OSError as e:
            return {"success": False, "error": f"Windows proxy setup failed: {e}"}

    def _connect_linux(self, port_int: int) -> dict[str, Any]:
        gset = shutil.which("gsettings")
        if not gset:
            return {
                "success": False,
                "error": (
                    "GNOME gsettings not found. Export "
                    f"HTTP_PROXY=http://127.0.0.1:{port_int} HTTPS_PROXY=http://127.0.0.1:{port_int}."
                ),
            }
        _, prev_mode, _ = _run_cmd([gset, "get", "org.gnome.system.proxy", "mode"])
        if self._load_backup() is None:
            self._save_backup(
                {"platform": "linux", "mode": prev_mode.strip("'") or "none"}
            )
        for cmd in (
            [gset, "set", "org.gnome.system.proxy", "mode", "manual"],
            [gset, "set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
            [gset, "set", "org.gnome.system.proxy.http", "port", str(port_int)],
            [gset, "set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
            [gset, "set", "org.gnome.system.proxy.https", "port", str(port_int)],
        ):
            rc, _, err = _run_cmd(cmd)
            if rc != 0:
                return {"success": False, "error": err or "gsettings failed"}
        return {
            "success": True,
            "system_proxy": self.get_status(port_int),
            "message": f"Connected GNOME system proxy -> 127.0.0.1:{port_int}.",
        }

    def disconnect(
        self, proxy_port: int = 8888, *, allow_gui_prompt: bool = False
    ) -> dict[str, Any]:
        """Restore prior OS proxy configuration cleanly and clear DeceptEnv proxy env vars."""
        backup = self._load_backup()
        if sys.platform == "darwin":
            lc_bin = shutil.which("launchctl")
            if lc_bin:
                for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                    _run_cmd([lc_bin, "unsetenv", var])

            ns_bin = shutil.which("networksetup")
            status_now = self.get_status(proxy_port)
            if not status_now["connected"] and backup is None:
                return {
                    "success": True,
                    "system_proxy": status_now,
                    "message": "macOS system proxy was already disconnected.",
                }
            service = (
                str(backup.get("service"))
                if backup and isinstance(backup.get("service"), str)
                else self._detect_macos_service()
            )
            if ns_bin and service and _SAFE_SERVICE_RE.fullmatch(service):
                prev_web = backup.get("web", {}) if isinstance(backup, dict) else {}
                prev_sec = backup.get("sec", {}) if isinstance(backup, dict) else {}
                restore_cmds: list[list[str]] = []
                if (
                    isinstance(prev_web, dict)
                    and prev_web.get("enabled")
                    and isinstance(prev_web.get("server"), str)
                    and _SAFE_PROXY_HOST_RE.fullmatch(prev_web["server"])
                    and 0 < int(prev_web.get("port", 0)) <= 65535
                ):
                    restore_cmds.append(
                        [
                            ns_bin,
                            "-setwebproxy",
                            service,
                            str(prev_web["server"]),
                            str(int(prev_web["port"])),
                        ]
                    )
                    restore_cmds.append([ns_bin, "-setwebproxystate", service, "on"])
                else:
                    restore_cmds.append([ns_bin, "-setwebproxystate", service, "off"])

                if (
                    isinstance(prev_sec, dict)
                    and prev_sec.get("enabled")
                    and isinstance(prev_sec.get("server"), str)
                    and _SAFE_PROXY_HOST_RE.fullmatch(prev_sec["server"])
                    and 0 < int(prev_sec.get("port", 0)) <= 65535
                ):
                    restore_cmds.append(
                        [
                            ns_bin,
                            "-setsecurewebproxy",
                            service,
                            str(prev_sec["server"]),
                            str(int(prev_sec["port"])),
                        ]
                    )
                    restore_cmds.append(
                        [ns_bin, "-setsecurewebproxystate", service, "on"]
                    )
                else:
                    restore_cmds.append(
                        [ns_bin, "-setsecurewebproxystate", service, "off"]
                    )

                all_ok = True
                last_err = ""
                for cmd_args in restore_cmds:
                    rc_r, _, err_r = _run_cmd(cmd_args)
                    if rc_r != 0:
                        all_ok = False
                        last_err = err_r
                        break
                if all_ok:
                    self._clear_backup()
                    return {
                        "success": True,
                        "system_proxy": self.get_status(proxy_port),
                        "message": f"Restored macOS {service} proxy configuration.",
                    }
                if allow_gui_prompt:
                    osa_bin = shutil.which("osascript")
                    if osa_bin:
                        cmd_str = " && ".join(
                            " ".join(f"'{arg}'" if " " in arg else arg for arg in args)
                            for args in restore_cmds
                        )
                        escaped = cmd_str.replace('"', '\\"')
                        rc_o, _, _ = _run_cmd(
                            [
                                osa_bin,
                                "-e",
                                f'do shell script "{escaped}" with administrator privileges',
                            ],
                            timeout_s=30.0,
                        )
                        if rc_o == 0:
                            self._clear_backup()
                            return {
                                "success": True,
                                "system_proxy": self.get_status(proxy_port),
                                "message": f"Restored macOS {service} proxy configuration.",
                            }
                return {
                    "success": False,
                    "error": last_err or "Could not disable macOS system proxy.",
                    "system_proxy": self.get_status(proxy_port),
                }

        elif sys.platform == "win32":
            try:
                winreg_mod: Any = importlib.import_module("winreg")

                key_path = (
                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
                )
                with winreg_mod.OpenKey(
                    winreg_mod.HKEY_CURRENT_USER, key_path, 0, winreg_mod.KEY_ALL_ACCESS
                ) as key:
                    prev_enable = int(backup.get("enable", 0)) if backup else 0
                    prev_server = str(backup.get("server", "")) if backup else ""
                    winreg_mod.SetValueEx(
                        key, "ProxyEnable", 0, winreg_mod.REG_DWORD, prev_enable
                    )
                    if prev_server:
                        winreg_mod.SetValueEx(
                            key, "ProxyServer", 0, winreg_mod.REG_SZ, prev_server
                        )
                self._clear_backup()
            except OSError as e:
                return {"success": False, "error": str(e)}

        else:
            gset = shutil.which("gsettings")
            if gset:
                prev_mode = str(backup.get("mode", "none")) if backup else "none"
                if prev_mode not in ("none", "manual", "auto"):
                    prev_mode = "none"
                _run_cmd([gset, "set", "org.gnome.system.proxy", "mode", prev_mode])
            self._clear_backup()

        return {
            "success": True,
            "system_proxy": self.get_status(proxy_port),
            "message": "System proxy disconnected cleanly.",
        }
