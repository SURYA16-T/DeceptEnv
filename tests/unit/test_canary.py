import contextlib
import os
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from deceptenv.canary.deployer import CanaryDeployer
from deceptenv.canary.registry import CanaryRegistry
from deceptenv.exceptions import CanaryRegistryCorruption, SecurityBoundaryViolation


def test_canary_registry_thread_safety(tmp_path: Path) -> None:
    registry = CanaryRegistry()

    files = []
    for i in range(100):
        f = tmp_path / f"test_{i}.txt"
        f.write_text("dummy")
        files.append(f)

    def worker(paths: list[Path]) -> None:
        for p in paths:
            registry.register(p)

    chunks = [files[i::4] for i in range(4)]
    threads = []
    for chunk in chunks:
        t = threading.Thread(target=worker, args=(chunk,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    for f in files:
        assert registry.is_canary(f)


def test_canary_deployer_aws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    deployer = CanaryDeployer(tmp_path)
    aws_file = deployer.deploy_aws_credentials()

    assert aws_file.exists()
    assert aws_file.name == "credentials.honey"
    assert (tmp_path / ".aws" / "credentials.honey").exists()

    if os.name == "posix":
        stat = os.stat(aws_file)
        assert (stat.st_mode & 0o777) == 0o600


def test_canary_deployer_chrome_cookies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    deployer = CanaryDeployer(tmp_path)
    cookie_file = deployer.deploy_chrome_cookies()

    assert cookie_file.exists()
    assert cookie_file.name == "Cookies.honey"

    with contextlib.closing(sqlite3.connect(cookie_file)) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT host_key FROM cookies")
        rows = cursor.fetchall()

    hosts = [r[0] for r in rows]
    assert ".google.com" in hosts
    assert ".github.com" in hosts

    if os.name == "posix":
        stat = os.stat(cookie_file)
        assert (stat.st_mode & 0o777) == 0o600


def test_canary_deployer_env_file(tmp_path: Path) -> None:
    deployer = CanaryDeployer(tmp_path)
    env_file = deployer.deploy_env_file()

    assert env_file.exists()
    assert env_file.name == ".env.honey"

    content = env_file.read_text()
    assert "OPENAI_API_KEY" in content

    if os.name == "posix":
        stat = os.stat(env_file)
        assert (stat.st_mode & 0o777) == 0o600


def test_canary_deployer_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify that deploying canaries multiple times does not append duplicate extensions or crash."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    deployer = CanaryDeployer(tmp_path)

    # First deployment
    aws1 = deployer.deploy_aws_credentials()
    chrome1 = deployer.deploy_chrome_cookies()
    env1 = deployer.deploy_env_file()
    sys1 = deployer.deploy_system_config()

    # Second deployment
    aws2 = deployer.deploy_aws_credentials()
    chrome2 = deployer.deploy_chrome_cookies()
    env2 = deployer.deploy_env_file()
    sys2 = deployer.deploy_system_config()

    # Third deployment
    aws3 = deployer.deploy_aws_credentials()
    chrome3 = deployer.deploy_chrome_cookies()
    env3 = deployer.deploy_env_file()
    sys3 = deployer.deploy_system_config()

    assert aws1 == aws2 == aws3
    assert aws1.name == "credentials.honey"
    assert chrome1 == chrome2 == chrome3
    assert chrome1.name == "Cookies.honey"
    assert env1 == env2 == env3
    assert env1.name == ".env.honey"
    assert sys1 == sys2 == sys3


def test_canary_deployer_static_resolvers(tmp_path: Path) -> None:
    aws_path = CanaryDeployer.get_aws_credentials_path()
    assert aws_path.name == "credentials.honey"

    chrome_path = CanaryDeployer.get_chrome_cookies_path(tmp_path)
    assert chrome_path.name == "Cookies.honey"

    sys_path = CanaryDeployer.get_system_config_path()
    assert sys_path.name.endswith(".honey")

    env_path = CanaryDeployer.get_env_file_path(tmp_path)
    assert env_path == tmp_path / ".env.honey"


def test_canary_deployer_boundary_violation(tmp_path: Path) -> None:
    from unittest.mock import patch

    deployer = CanaryDeployer(tmp_path / "sub")
    with patch.object(
        deployer,
        "get_env_file_path",
        return_value=tmp_path / "other" / ".env.honey",
    ):
        with pytest.raises(SecurityBoundaryViolation):
            deployer.deploy_env_file()


def test_canary_deployer_generate_token(tmp_path: Path) -> None:
    deployer = CanaryDeployer(tmp_path)
    token = deployer.generate_token()
    assert isinstance(token, str)
    assert len(token) == 64


def test_canary_registry_get_metadata(tmp_path: Path) -> None:
    registry = CanaryRegistry()
    f = tmp_path / "meta_test.honey"
    f.write_text("test content")
    registry.register(f)

    meta = registry.get_canary_metadata(f)
    assert "hash" in meta
    assert isinstance(meta["hash"], str)
    assert len(meta["hash"]) == 64  # SHA-256 hex


def test_canary_registry_get_metadata_unregistered(tmp_path: Path) -> None:
    registry = CanaryRegistry()
    f = tmp_path / "unregistered.honey"
    f.write_text("dummy")
    with pytest.raises(CanaryRegistryCorruption):
        registry.get_canary_metadata(f)


def test_canary_registry_unregister(tmp_path: Path) -> None:
    registry = CanaryRegistry()
    f = tmp_path / "unreg_test.honey"
    f.write_text("dummy")
    registry.register(f)
    assert registry.is_canary(f)

    registry.unregister(f)
    assert not registry.is_canary(f)


def test_canary_registry_unregister_nonexistent(tmp_path: Path) -> None:
    registry = CanaryRegistry()
    f = tmp_path / "ghost.honey"
    f.write_text("dummy")
    # Should not raise
    registry.unregister(f)


def test_canary_deployer_hmac_key_persistence(tmp_path: Path) -> None:
    deployer = CanaryDeployer(tmp_path)
    key1 = deployer._get_deploy_key()
    key2 = deployer._get_deploy_key()
    assert key1 == key2  # Must return same key on second call
    assert len(key1) == 32


def test_canary_deployer_sandbox_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When home dirs are inaccessible/non-writable, getters fall back to base_dir."""
    base_dir = tmp_path / "canaries"
    base_dir.mkdir()

    monkeypatch.setattr(
        CanaryDeployer, "_can_use_directory", staticmethod(lambda _: False)
    )
    assert (
        CanaryDeployer.get_aws_credentials_path(base_dir)
        == base_dir / "credentials.honey"
    )
    assert CanaryDeployer.get_system_config_path(base_dir).parent == base_dir
    assert CanaryDeployer.get_system_config_path(base_dir).name.endswith(".honey")


def test_canary_deployer_rejects_symlink_targets(
    tmp_path: Path, make_symlink: Callable[..., None]
) -> None:
    deployer = CanaryDeployer(tmp_path)
    victim = tmp_path / "real_secret.txt"
    victim.write_text("KEEP_ME_SAFE")

    symlink_target = tmp_path / ".env.honey"
    make_symlink(symlink_target, victim)

    with pytest.raises(SecurityBoundaryViolation, match="symlink"):
        deployer.deploy_env_file()
    assert victim.read_text() == "KEEP_ME_SAFE"

    cookie_link = tmp_path / "Cookies.honey"
    make_symlink(cookie_link, victim)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            CanaryDeployer,
            "get_chrome_cookies_path",
            staticmethod(lambda _: cookie_link),
        )
        with pytest.raises(SecurityBoundaryViolation, match="symlink"):
            deployer.deploy_chrome_cookies()
    assert victim.read_text() == "KEEP_ME_SAFE"


def test_canary_registry_preserves_armed_timestamps(tmp_path: Path) -> None:
    """Registering a canary must preserve st_atime < st_mtime for APFS/relatime detection."""
    deployer = CanaryDeployer(tmp_path)
    env_canary = deployer.deploy_env_file()
    registry = CanaryRegistry()
    registry.register(env_canary)

    st = os.stat(env_canary)
    assert st.st_atime_ns < st.st_mtime_ns


def test_aws_canary_does_not_leak_hmac_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    deployer = CanaryDeployer(tmp_path)
    aws_file = deployer.deploy_aws_credentials()
    text = aws_file.read_text()

    assert "DECEPTENV_SIG=" in text
    assert "DECEPTENV_HMAC_KEY" not in text
    key_file = tmp_path / ".deceptenv_hmac.key"
    assert key_file.exists()
    if os.name == "posix":
        assert (os.stat(key_file).st_mode & 0o777) == 0o600


def test_registry_rejects_symlink_registration(
    tmp_path: Path, make_symlink: Callable[..., None]
) -> None:
    real = tmp_path / "real.honey"
    real.write_text("dummy")
    sym = tmp_path / "sym.honey"
    make_symlink(sym, real)

    registry = CanaryRegistry()
    with pytest.raises(CanaryRegistryCorruption, match="symlink"):
        registry.register(sym)
