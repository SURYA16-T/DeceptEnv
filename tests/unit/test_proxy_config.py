"""Unit tests for cross-platform OS proxy wiring and isolated protected browser launching."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

import deceptenv.platform.proxy_config as pc
from deceptenv.platform.proxy_config import (
    NetworkSecurityPermissions,
    SystemProxyManager,
    _parse_networksetup_proxy,
    _parse_scutil_proxy,
    find_supported_browser,
    find_supported_browsers,
    launch_protected_browser,
)


def test_parsers_scutil_and_networksetup() -> None:
    sc = """<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8888
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 8888
  HTTPSProxy : 127.0.0.1
  BadInt : not_a_num
}"""
    parsed = _parse_scutil_proxy(sc)
    assert parsed["HTTPEnable"] == 1
    assert parsed["HTTPPort"] == 8888
    assert parsed["HTTPProxy"] == "127.0.0.1"
    assert parsed["HTTPSEnable"] == 1
    assert parsed["HTTPSPort"] == 8888
    assert parsed["HTTPSProxy"] == "127.0.0.1"

    ns_raw = "Enabled: Yes\nServer: 10.0.0.2\nPort: 3128\n"
    ns = _parse_networksetup_proxy(ns_raw)
    assert ns == {"enabled": True, "server": "10.0.0.2", "port": 3128}


def test_find_and_launch_protected_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_symlink: Any
) -> None:
    bad_port = launch_protected_browser(proxy_port=0, profile_base_dir=tmp_path)
    assert bad_port["success"] is False

    monkeypatch.setattr(pc, "find_supported_browser", lambda *_a: None)
    no_br = launch_protected_browser(proxy_port=8888, profile_base_dir=tmp_path)
    assert no_br["success"] is False
    assert "No Chrome/Firefox" in no_br["error"]

    # Refuse symlinked profile directory cleanly
    monkeypatch.setattr(
        pc, "find_supported_browser", lambda *_a: ("Google Chrome", "/fake/chrome")
    )
    sym_profile = tmp_path / "protected_browser_profile"
    sym_target = tmp_path / "real_dir"
    sym_target.mkdir()
    make_symlink(sym_profile, sym_target, is_dir=True)
    sym_res = launch_protected_browser(proxy_port=8888, profile_base_dir=tmp_path)
    assert sym_res["success"] is False
    assert "symlinked" in sym_res["error"].lower()

    # Valid isolated Chrome launch captures exact proxy + user-data-dir isolation flags
    if os.path.islink(sym_profile) or sym_profile.is_file():
        sym_profile.unlink()
    elif sym_profile.is_dir():
        sym_profile.rmdir()
    launched_cmds: list[list[str]] = []

    def _fake_popen(cmd: list[str], **_kwargs: Any) -> object:
        launched_cmds.append(cmd)
        return object()

    monkeypatch.setattr(pc.subprocess, "Popen", _fake_popen)
    ok_res = launch_protected_browser(
        proxy_port=8888,
        dashboard_url="http://127.0.0.1:8080",
        profile_base_dir=tmp_path,
    )
    assert ok_res["success"] is True
    assert ok_res["browser"] == "Google Chrome"
    assert len(launched_cmds) == 1
    cmd = launched_cmds[0]
    assert "--proxy-server=http://127.0.0.1:8888" in cmd
    assert any(a.startswith("--user-data-dir=") for a in cmd)
    assert "http://127.0.0.1:8080" in cmd


def test_find_supported_browser_linux_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        pc.shutil,
        "which",
        lambda name: "/usr/bin/chromium" if name == "chromium" else None,
    )
    res = find_supported_browser()
    assert res == ("Chromium", "/usr/bin/chromium")


def test_macos_connect_rollback_elevated_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_symlink: Any
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(pc.shutil, "which", lambda name: f"/usr/sbin/{name}")

    state_file = tmp_path / ".deceptenv_sys_proxy.json"
    mgr = SystemProxyManager(state_file)

    # Reject symlinked backup files cleanly
    sym_state = tmp_path / "sym_proxy.json"
    make_symlink(sym_state, tmp_path / "missing.json")
    sym_mgr = SystemProxyManager(sym_state)
    sym_mgr._save_backup({"service": "Wi-Fi"})
    assert sym_mgr._load_backup() is None

    # 1. Fail direct networksetup + declined GUI prompt -> rollback backup & launchctl env cleanly
    cmds_seen: list[list[str]] = []

    def _fake_run_declined(args: list[str], **_kw: Any) -> tuple[int, str, str]:
        cmds_seen.append(args)
        joined = " ".join(args)
        if "-listallnetworkservices" in joined:
            return 0, "*Bluetooth\nWi-Fi\nThunderbolt Bridge\n", ""
        if "-getwebproxy" in joined or "-getsecurewebproxy" in joined:
            return 0, "Enabled: No\nServer:\nPort: 0\n", ""
        if "--proxy" in joined:
            return 0, "HTTPEnable : 0\nHTTPSEnable : 0\n", ""
        if "launchctl" in joined:
            return 0, "", ""
        if "-setwebproxy" in joined or "osascript" in joined:
            return 1, "", "User canceled."
        return 0, "", ""

    monkeypatch.setattr(pc, "_run_cmd", _fake_run_declined)
    fail_res = mgr.connect(proxy_port=8888, allow_gui_prompt=True)
    assert fail_res["success"] is False
    assert fail_res["requires_auth"] is True
    assert not state_file.exists()
    assert any("unsetenv" in " ".join(c) for c in cmds_seen)

    # 2. Succeed via GUI prompt and restore custom prior Wi-Fi proxy cleanly on disconnect
    custom_scutil = (
        "HTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : 8888\n"
        "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 8888\n"
    )
    connected_flag = {"on": False}
    restore_cmds: list[list[str]] = []

    def _fake_run_ok(args: list[str], **_kw: Any) -> tuple[int, str, str]:
        restore_cmds.append(args)
        joined = " ".join(args)
        if args and args[0].endswith("osascript"):
            connected_flag["on"] = "127.0.0.1 8888" in joined
            return 0, "", ""
        if "-listallnetworkservices" in joined:
            return 0, "Wi-Fi\n", ""
        if "-getwebproxy" in joined:
            return 0, "Enabled: Yes\nServer: corp.proxy.local\nPort: 3128\n", ""
        if "-getsecurewebproxy" in joined:
            return 0, "Enabled: No\nServer:\nPort: 0\n", ""
        if "--proxy" in joined:
            return (0, custom_scutil, "") if connected_flag["on"] else (0, "", "")
        if "launchctl getenv" in joined:
            return (
                (0, "http://127.0.0.1:8888", "")
                if connected_flag["on"]
                else (1, "", "")
            )
        if "-setwebproxy " in joined and "127.0.0.1" in joined:
            return 1, "", "Authorization required"
        if "-setwebproxy " in joined and "corp.proxy.local" in joined:
            connected_flag["on"] = False
            return 0, "", ""
        if "-setsecurewebproxystate" in joined:
            return 0, "", ""
        return 0, "", ""

    monkeypatch.setattr(pc, "_run_cmd", _fake_run_ok)
    ok_conn = mgr.connect(proxy_port=8888, allow_gui_prompt=True)
    assert ok_conn["success"] is True
    assert ok_conn["system_proxy"]["connected"] is True
    assert state_file.exists()
    backup_data = json.loads(state_file.read_text(encoding="utf-8"))
    assert backup_data["web"]["server"] == "corp.proxy.local"

    ok_disc = mgr.disconnect(proxy_port=8888, allow_gui_prompt=False)
    assert ok_disc["success"] is True
    assert not state_file.exists()
    assert any("corp.proxy.local" in " ".join(c) for c in restore_cmds)


def test_linux_gsettings_connect_and_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        pc.shutil,
        "which",
        lambda name: "/usr/bin/gsettings" if name == "gsettings" else None,
    )
    gstate = {"mode": "'none'", "host": "'127.0.0.1'", "port": "8888"}

    def _fake_linux_cmd(args: list[str], **_kw: Any) -> tuple[int, str, str]:
        if len(args) >= 4 and args[1] == "get":
            key = args[3]
            return 0, gstate.get(key, ""), ""
        if len(args) >= 5 and args[1] == "set":
            key, val = args[3], args[4]
            gstate[key] = f"'{val}'" if key != "port" else val
            return 0, "", ""
        return 0, "", ""

    monkeypatch.setattr(pc, "_run_cmd", _fake_linux_cmd)
    mgr = SystemProxyManager(tmp_path / "linux_proxy.json")
    conn = mgr.connect(proxy_port=8888)
    assert conn["success"] is True
    assert conn["system_proxy"]["connected"] is True

    disc = mgr.disconnect(proxy_port=8888)
    assert disc["success"] is True
    assert gstate["mode"] == "'none'"


def test_windows_registry_connect_status_and_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "pf"))
    monkeypatch.setenv("PROGRAMFILES(X86)", str(tmp_path / "pfx86"))

    reg_store: dict[str, Any] = {"ProxyEnable": 0, "ProxyServer": "old.corp:8080"}

    class _FakeKey:
        def __enter__(self) -> _FakeKey:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    class _FakeWinreg:
        HKEY_CURRENT_USER = 1
        KEY_ALL_ACCESS = 2
        REG_DWORD = 4
        REG_SZ = 1

        @staticmethod
        def OpenKey(*_args: Any) -> _FakeKey:
            return _FakeKey()

        @staticmethod
        def QueryValueEx(_key: Any, name: str) -> tuple[Any, int]:
            return reg_store[name], 1

        @staticmethod
        def SetValueEx(_key: Any, name: str, _res: int, _t: int, val: Any) -> None:
            reg_store[name] = val

    orig_import = pc.importlib.import_module
    monkeypatch.setattr(
        pc.importlib,
        "import_module",
        lambda name: _FakeWinreg if name == "winreg" else orig_import(name),
    )

    mgr = SystemProxyManager(tmp_path / "win_proxy.json")
    assert mgr.get_status(8888)["connected"] is False

    conn = mgr.connect(proxy_port=8888)
    assert conn["success"] is True
    assert conn["system_proxy"]["connected"] is True
    assert reg_store["ProxyEnable"] == 1
    assert reg_store["ProxyServer"] == "127.0.0.1:8888"

    disc = mgr.disconnect(proxy_port=8888)
    assert disc["success"] is True
    assert reg_store["ProxyEnable"] == 0
    assert reg_store["ProxyServer"] == "old.corp:8080"


def test_launch_browser_oserror_handled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        pc, "find_supported_browser", lambda *_a: ("Google Chrome", "/fake/chrome")
    )

    def _boom(*_a: Any, **_kw: Any) -> object:
        raise OSError("missing binary")

    monkeypatch.setattr(pc.subprocess, "Popen", _boom)
    res = launch_protected_browser(proxy_port=8888, profile_base_dir=tmp_path)
    assert res["success"] is False
    assert "Failed launching Google Chrome" in res["error"]


def test_firefox_browser_detection_and_isolated_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_symlink: Any
) -> None:
    # Detect both Chrome and Firefox via mocked Linux PATH
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        pc.shutil,
        "which",
        lambda name: (
            f"/usr/bin/{name}" if name in ("google-chrome", "firefox") else None
        ),
    )
    browsers = find_supported_browsers()
    assert [b["id"] for b in browsers] == ["chrome", "firefox"]
    assert find_supported_browser("firefox") == ("Firefox", "/usr/bin/firefox")

    # Unsupported browser selector fails safely
    bad_sel = launch_protected_browser(
        proxy_port=8888, profile_base_dir=tmp_path, browser="unknown"
    )
    assert bad_sel["success"] is False

    # Refuse symlinked user.js inside protected_firefox_profile cleanly
    fx_prof = tmp_path / "protected_firefox_profile"
    fx_prof.mkdir()
    make_symlink(fx_prof / "user.js", tmp_path / "outside.js")
    sym_fx = launch_protected_browser(
        proxy_port=8888, profile_base_dir=tmp_path, browser="firefox"
    )
    assert sym_fx["success"] is False
    assert "user.js" in sym_fx["error"]

    # Valid isolated Firefox launch writes strict user.js and invokes -no-remote -profile
    (fx_prof / "user.js").unlink()
    launched_fx: list[list[str]] = []
    monkeypatch.setattr(
        pc.subprocess,
        "Popen",
        lambda cmd, **_kw: launched_fx.append(cmd) or object(),
    )
    ok_fx = launch_protected_browser(
        proxy_port=8888,
        dashboard_url="http://127.0.0.1:8080",
        profile_base_dir=tmp_path,
        browser="firefox",
    )
    assert ok_fx["success"] is True
    assert ok_fx["engine"] == "firefox"
    assert "-no-remote" in launched_fx[0]
    assert "-profile" in launched_fx[0]
    user_js_txt = (fx_prof / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("network.proxy.type", 1);' in user_js_txt
    assert 'user_pref("network.proxy.http", "127.0.0.1");' in user_js_txt
    assert 'user_pref("network.proxy.ssl_port", 8888);' in user_js_txt
    assert 'user_pref("network.trr.mode", 5);' in user_js_txt


def test_macos_auth_60008_sandbox_detection_and_permissions_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(pc.shutil, "which", lambda name: f"/usr/sbin/{name}")

    def _run_60008(args: list[str], **_kw: Any) -> tuple[int, str, str]:
        joined = " ".join(args)
        if "-listallnetworkservices" in joined or "-setwebproxy" in joined:
            return 1, "", "AuthorizationCreate() failed: -60008"
        if "--proxy" in joined:
            return 0, "", ""
        return 0, "", ""

    monkeypatch.setattr(pc, "_run_cmd", _run_60008)
    mgr = SystemProxyManager(tmp_path / ".deceptenv_sys_proxy.json")
    st = mgr.get_status(8888)
    assert st["auth_sandbox_blocked"] is True
    assert "-60008" in st["preflight_note"]

    conn = mgr.connect(proxy_port=8888, allow_gui_prompt=True)
    assert conn["success"] is False
    assert conn["auth_sandbox_blocked"] is True
    assert conn["error_code"] == "MACOS_AUTH_SANDBOX_60008"
    assert not (tmp_path / ".deceptenv_sys_proxy.json").exists()

    # NetworkSecurityPermissions persistence + POSIX permission hardening
    perm_path = tmp_path / ".deceptenv_permissions.json"
    perms = NetworkSecurityPermissions(perm_path)
    assert perms.snapshot()["mode"] == "pending_consent"
    snap = perms.update(
        network_inspection=False,
        system_proxy_control=False,
        browser_isolation=True,
    )
    assert snap["configured"] is True
    assert snap["mode"] == "local_only"
    reloaded = NetworkSecurityPermissions(perm_path)
    assert reloaded.network_inspection is False
    assert reloaded.system_proxy_control is False
