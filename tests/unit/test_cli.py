import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from deceptenv.cli import app, async_run

runner = CliRunner()


def test_cli_init_list_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    # 1. Test init
    result_init = runner.invoke(app, ["init"])
    assert result_init.exit_code == 0
    assert "Deployed AWS Canary" in result_init.stdout
    assert "Deployed Chrome Canary" in result_init.stdout
    assert "Deployed .env Canary" in result_init.stdout
    assert "Deployed System Config Canary" in result_init.stdout

    # 2. Test list-canaries
    result_list = runner.invoke(app, ["list-canaries"])
    assert result_list.exit_code == 0
    assert "Active" in result_list.stdout

    # 3. Test clean
    result_clean = runner.invoke(app, ["clean"])
    assert result_clean.exit_code == 0
    assert "Successfully cleaned" in result_clean.stdout

    # 4. Clean again should clean 0
    result_clean_empty = runner.invoke(app, ["clean"])
    assert result_clean_empty.exit_code == 0
    assert "Successfully cleaned 0 canaries" in result_clean_empty.stdout


def test_cli_version_and_dashboard_help() -> None:
    res_ver = runner.invoke(app, ["--version"])
    assert res_ver.exit_code == 0
    assert "DeceptEnv v" in res_ver.stdout

    res_dash = runner.invoke(app, ["dashboard", "--help"])
    assert res_dash.exit_code == 0
    assert "--proxy-port" in res_dash.stdout


def test_cli_init_exception_handled() -> None:
    with patch(
        "deceptenv.canary.deployer.CanaryDeployer.deploy_aws_credentials",
        side_effect=RuntimeError("Disk failure"),
    ):
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 1
        assert "Failed to deploy canaries" in result.stdout


@pytest.mark.asyncio
async def test_cli_async_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    runner.invoke(app, ["init"])

    # Run async_run briefly then cancel
    task = asyncio.create_task(async_run())
    await asyncio.sleep(0.1)
    task.cancel()
    try:
        await task
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass


def test_cli_run_command_keyboard_interrupt() -> None:
    with patch("deceptenv.cli.async_run", side_effect=KeyboardInterrupt):
        result = runner.invoke(app, ["run"])
        assert result.exit_code == 0
        assert "Shutting down DeceptEnv" in result.stdout


def test_cli_proxy_commands_and_clean_proxy_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("os.getcwd", lambda: str(tmp_path))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    res_help = runner.invoke(app, ["dashboard", "--help"])
    assert res_help.exit_code == 0
    assert "--system-proxy" in res_help.stdout

    with patch(
        "deceptenv.cli.SystemProxyManager.connect",
        return_value={"success": True, "message": "Connected Wi-Fi"},
    ):
        res_ok = runner.invoke(app, ["connect-proxy"])
        assert res_ok.exit_code == 0
        assert "Connected Wi-Fi" in res_ok.stdout

    with patch(
        "deceptenv.cli.SystemProxyManager.connect",
        return_value={"success": False, "error": "Auth denied"},
    ):
        res_fail = runner.invoke(app, ["connect-proxy", "--no-gui"])
        assert res_fail.exit_code == 1
        assert "Auth denied" in res_fail.stdout

    with patch(
        "deceptenv.cli.SystemProxyManager.disconnect",
        return_value={"success": True, "message": "Restored Wi-Fi"},
    ):
        res_un = runner.invoke(app, ["unproxy"])
        assert res_un.exit_code == 0
        assert "Restored Wi-Fi" in res_un.stdout

    with patch(
        "deceptenv.cli.launch_protected_browser",
        return_value={"success": True, "message": "Launched Chrome"},
    ):
        res_br = runner.invoke(app, ["protect-chrome"])
        assert res_br.exit_code == 0
        assert "Launched Chrome" in res_br.stdout

    with patch(
        "deceptenv.cli.launch_protected_browser",
        return_value={"success": True, "message": "Launched Firefox"},
    ):
        res_fx = runner.invoke(app, ["protect-firefox"])
        assert res_fx.exit_code == 0
        assert "Launched Firefox" in res_fx.stdout

    with patch(
        "deceptenv.cli.SystemProxyManager.connect",
        return_value={
            "success": False,
            "auth_sandbox_blocked": True,
            "error": "blocked -60008",
        },
    ):
        res_60008 = runner.invoke(app, ["connect-proxy", "--yes"])
        assert res_60008.exit_code == 1
        assert "protect-firefox" in res_60008.stdout

    with (
        patch(
            "deceptenv.cli.SystemProxyManager.get_status",
            return_value={
                "connected": False,
                "service": "Wi-Fi",
                "auth_sandbox_blocked": True,
                "preflight_note": "Use Terminal.app",
            },
        ),
        patch(
            "deceptenv.cli.find_supported_browsers",
            return_value=[
                {
                    "id": "firefox",
                    "name": "Firefox",
                    "engine": "firefox",
                    "executable": "/fx",
                }
            ],
        ),
    ):
        res_doc = runner.invoke(app, ["doctor"])
        assert res_doc.exit_code == 0
        assert "Firefox" in res_doc.stdout
        assert "-60008" in res_doc.stdout

    # Clean auto-restores leftover system proxy backup file when present
    cdir = tmp_path / ".deceptenv_canaries"
    cdir.mkdir(parents=True, exist_ok=True)
    backup_p = cdir / ".deceptenv_sys_proxy.json"
    backup_p.write_text('{"service": "Wi-Fi"}')
    with patch(
        "deceptenv.cli.SystemProxyManager.disconnect",
        return_value={"success": True, "message": "Restored"},
    ) as mock_disc:
        res_clean = runner.invoke(app, ["clean"])
        assert res_clean.exit_code == 0
        assert mock_disc.called
