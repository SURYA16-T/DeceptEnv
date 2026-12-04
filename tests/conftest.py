from __future__ import annotations

import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest


def _reset_web_singletons() -> None:
    """Reset deceptenv.web global caches and daemons if the module has been loaded."""
    web_mod = sys.modules.get("deceptenv.web")
    if web_mod is None:
        return
    if web_mod._MONITOR.is_running():
        web_mod._MONITOR.stop()
    if web_mod._PROXY.is_running():
        web_mod._PROXY.stop()
    with web_mod._CACHE_LOCK:
        web_mod._CACHED_CONFIG = None
        web_mod._CACHED_ADAPTER = None
        web_mod._CACHED_BLOCKER = None
        web_mod._CACHED_SYS_PROXY = None
        web_mod._CACHED_PERMS = None
        web_mod._CONNECTED_SYS_PROXY = False
    web_mod._AUTH_TOKEN = None
    with web_mod._LOCK:
        web_mod._HASH_CACHE.clear()
        web_mod._STATE.update(
            {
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
        )


@pytest.fixture(autouse=True)
def _isolate_web_state() -> Iterator[None]:
    """Ensure tests never leak cached web config, blocker, monitor, or proxy state."""
    _reset_web_singletons()
    yield
    _reset_web_singletons()


@pytest.fixture
def make_symlink(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Create a real symlink, or emulate one via Path.is_symlink if Windows restricts symlinks."""
    emulated: set[Path] = set()
    orig_is_symlink = Path.is_symlink
    orig_unlink = Path.unlink
    orig_rmdir = Path.rmdir

    def _is_symlink(self: Path) -> bool:
        if self in emulated:
            return True
        return orig_is_symlink(self)

    def _unlink(self: Path, missing_ok: bool = False) -> None:
        emulated.discard(self)
        orig_unlink(self, missing_ok=missing_ok)

    def _rmdir(self: Path) -> None:
        emulated.discard(self)
        orig_rmdir(self)

    monkeypatch.setattr(Path, "is_symlink", _is_symlink)
    monkeypatch.setattr(Path, "unlink", _unlink)
    monkeypatch.setattr(Path, "rmdir", _rmdir)

    def _create(link_path: Path, target: Path, *, is_dir: bool = False) -> None:
        try:
            link_path.symlink_to(target, target_is_directory=is_dir)
        except OSError:
            if is_dir:
                link_path.mkdir(parents=True, exist_ok=True)
            else:
                link_path.write_text("emulated-symlink", encoding="utf-8")
            emulated.add(link_path)

    return _create


@pytest.fixture
def mock_canary_dir(tmp_path: Path) -> Path:
    """Provides a safe, isolated directory for canary tests."""
    canary_dir = tmp_path / ".deceptenv_test_canaries"
    canary_dir.mkdir()
    return canary_dir


@pytest.fixture
def mock_platform_adapter(mocker: Any) -> Any:
    """Mocks the platform adapter to prevent tests from executing real OS primitives."""
    # This assumes tests will use pytest-mock
    mock_adapter = mocker.MagicMock()
    mock_adapter.suspend_process.return_value = True
    return mock_adapter
