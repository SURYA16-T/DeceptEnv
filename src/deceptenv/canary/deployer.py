from __future__ import annotations

import contextlib
import hmac
import os
import secrets
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from deceptenv.exceptions import CanaryRegistryCorruption, SecurityBoundaryViolation

if TYPE_CHECKING:
    from deceptenv.canary.registry import CanaryRegistry


class CanaryDeployer:
    """Secure deployer for generating deceptive files and tokens."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir

    def generate_token(self) -> str:
        """Generate a cryptographically secure, randomized tripwire token."""
        return secrets.token_hex(32)

    @staticmethod
    def _can_use_directory(target_dir: Path) -> bool:
        """Return True if target_dir (or its nearest existing ancestor) is accessible and writable."""
        try:
            check = target_dir
            while not check.exists():
                if check.is_symlink() or check == check.parent:
                    return False
                check = check.parent
            return not check.is_symlink() and os.access(check, os.W_OK)
        except OSError:
            return False

    @staticmethod
    def _validate_target_safety(path: Path) -> None:
        """Reject symlinks and multi-hardlink targets to defeat link-based file overwrites."""
        if path.is_symlink():
            raise SecurityBoundaryViolation(
                f"Refusing to write canary through symlink: {path}"
            )
        if path.parent.is_symlink():
            raise SecurityBoundaryViolation(
                f"Refusing to write canary under symlinked parent: {path.parent}"
            )
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                raise SecurityBoundaryViolation(
                    f"Refusing non-regular canary target: {path}"
                )
            if st.st_nlink > 1:
                raise SecurityBoundaryViolation(
                    f"Refusing hardlinked canary target (nlink={st.st_nlink}): {path}"
                )
        except FileNotFoundError:
            pass

    @staticmethod
    def get_aws_credentials_path(base_dir: Path | None = None) -> Path:
        """Return the target path for synthetic AWS credentials."""
        aws_path = Path.home() / ".aws" / "credentials.honey"
        if base_dir is not None and not CanaryDeployer._can_use_directory(
            aws_path.parent
        ):
            return base_dir / "credentials.honey"
        return aws_path

    @staticmethod
    def get_chrome_cookies_path(base_dir: Path | None = None) -> Path:
        """Return the target path for synthetic Chrome cookies."""
        if sys.platform == "darwin":
            chrome_dir = (
                Path.home()
                / "Library"
                / "Application Support"
                / "Google"
                / "Chrome"
                / "Default"
            )
        elif sys.platform == "win32":
            localappdata = os.environ.get(
                "LOCALAPPDATA", str(Path.home() / "AppData" / "Local")
            )
            chrome_dir = (
                Path(localappdata) / "Google" / "Chrome" / "User Data" / "Default"
            )
        else:
            chrome_dir = Path.home() / ".config" / "google-chrome" / "Default"

        try:
            chrome_writable = (
                chrome_dir.exists()
                and not chrome_dir.is_symlink()
                and os.access(chrome_dir, os.W_OK)
            )
        except OSError:
            chrome_writable = False

        if not chrome_writable and base_dir is not None:
            return base_dir / "Cookies.honey"
        return chrome_dir / "Cookies.honey"

    @staticmethod
    def get_system_config_path(base_dir: Path | None = None) -> Path:
        """Return the target path for synthetic system configuration."""
        if sys.platform == "darwin":
            sys_path = (
                Path.home()
                / "Library"
                / "Preferences"
                / "com.apple.deceptenv.sys.plist.honey"
            )
        elif sys.platform == "win32":
            appdata = os.environ.get(
                "APPDATA", str(Path.home() / "AppData" / "Roaming")
            )
            sys_path = (
                Path(appdata) / "Microsoft" / "Windows" / "deceptenv_config.ini.honey"
            )
        else:
            sys_path = Path.home() / ".config" / "deceptenv" / "system.conf.honey"

        if base_dir is not None and not CanaryDeployer._can_use_directory(
            sys_path.parent
        ):
            return base_dir / sys_path.name
        return sys_path

    @staticmethod
    def get_env_file_path(base_dir: Path) -> Path:
        """Return the target path for synthetic .env file."""
        return base_dir / ".env.honey"

    @staticmethod
    def _arm_canary_timestamps(target_path: Path) -> None:
        """Ensure st_atime < st_mtime so APFS/relatime always updates st_atime on first read."""
        try:
            if target_path.is_symlink():
                return
            st = os.lstat(target_path)
            atime_ns = max(0, st.st_mtime_ns - 10_000_000_000)
            os.utime(target_path, ns=(atime_ns, st.st_mtime_ns))
        except OSError:
            pass

    def _safe_write(self, target_path: Path, content: bytes) -> Path:
        """Atomically write canary bytes via private 0o600 temp file, blocking symlinks and hardlinks."""
        self._validate_target_safety(target_path)

        final_path = target_path
        try:
            if final_path.exists() and not final_path.name.endswith(".honey"):
                final_path = final_path.with_name(final_path.name + ".honey")
            final_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            final_path = self.base_dir / (
                final_path.name
                if final_path.name.endswith(".honey")
                else final_path.name + ".honey"
            )
            if not final_path.resolve().is_relative_to(self.base_dir.resolve()):
                raise SecurityBoundaryViolation(
                    f"Fallback canary escaped base directory: {final_path}"
                ) from None
            final_path.parent.mkdir(parents=True, exist_ok=True)

        self._validate_target_safety(final_path)

        with tempfile.NamedTemporaryFile(
            dir=final_path.parent, prefix=".tmp_canary_", delete=False
        ) as tf:
            tmp_path = Path(tf.name)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            tf.write(content)
            tf.flush()

        try:
            self._validate_target_safety(final_path)
            os.replace(tmp_path, final_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

        try:
            os.chmod(final_path, 0o600)
        except OSError:
            pass
        self._arm_canary_timestamps(final_path)
        return final_path

    def _read_regular_key_bytes(self, key_path: Path) -> bytes | None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(key_path, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return None
            if os.name == "posix" and st.st_uid != os.getuid():
                return None
            with os.fdopen(fd, "rb") as f:
                fd = -1
                data = f.read(64)
                return data if len(data) == 32 else None
        except OSError:
            return None
        finally:
            if fd >= 0:
                os.close(fd)

    def _get_deploy_key(self) -> bytes:
        """Return a persistent 0o600 HMAC key, creating one atomically with O_EXCL | O_NOFOLLOW."""
        key_path = self.base_dir / ".deceptenv_hmac.key"
        if key_path.is_symlink():
            raise SecurityBoundaryViolation(
                f"Refusing HMAC key file through symlink: {key_path}"
            )
        existing = self._read_regular_key_bytes(key_path)
        if existing is not None:
            return existing

        key = secrets.token_bytes(32)
        try:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(key_path, flags, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(key)
            except FileExistsError:
                existing_after = self._read_regular_key_bytes(key_path)
                if existing_after is not None:
                    return existing_after
        except OSError:
            pass
        return key

    def deploy_aws_credentials(self) -> Path:
        """Create a synthetic AWS credentials file tagged with an HMAC signature (key kept external)."""
        target_path = self.get_aws_credentials_path(self.base_dir)

        access_key = f"AKIA{secrets.token_hex(8).upper()}"
        secret_key = secrets.token_hex(20)

        hmac_key = self._get_deploy_key()
        signature = hmac.new(hmac_key, access_key.encode(), "sha256").hexdigest()

        content = f"""[default]
aws_access_key_id = {access_key}
aws_secret_access_key = {secret_key}
# DECEPTENV_SIG={signature}
"""
        return self._safe_write(target_path, content.encode())

    def deploy_env_file(self) -> Path:
        """Create a plausible .env file trap."""
        target_path = self.get_env_file_path(self.base_dir)

        if not target_path.resolve().is_relative_to(self.base_dir.resolve()):
            raise SecurityBoundaryViolation(
                "Attempted to deploy canary outside configured directory."
            )

        content = f"""OPENAI_API_KEY=sk-{secrets.token_hex(24)}
DATABASE_URL=postgres://admin:{secrets.token_hex(8)}@localhost:5432/prod
STRIPE_SECRET_KEY=sk_live_{secrets.token_hex(24)}
"""
        return self._safe_write(target_path, content.encode())

    def deploy_chrome_cookies(self) -> Path:
        """Create a plausible SQLite database mimicking Chrome cookies atomically with 0o600 permissions."""
        target_path = self.get_chrome_cookies_path(self.base_dir)
        self._validate_target_safety(target_path)

        if self.base_dir.resolve() not in target_path.resolve().parents:
            try:
                parent_exists = target_path.parent.exists()
            except OSError:
                parent_exists = False
            if not parent_exists:
                target_path = self.base_dir / "Cookies.honey"
                if not target_path.resolve().is_relative_to(self.base_dir.resolve()):
                    raise SecurityBoundaryViolation(
                        "Attempted to deploy canary outside configured directory."
                    )

        final_path = target_path
        try:
            if final_path.exists() and not final_path.name.endswith(".honey"):
                final_path = final_path.with_name(final_path.name + ".honey")
            final_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            final_path = self.base_dir / "Cookies.honey"
            final_path.parent.mkdir(parents=True, exist_ok=True)

        self._validate_target_safety(final_path)

        with tempfile.NamedTemporaryFile(
            dir=final_path.parent, prefix=".tmp_cookies_", suffix=".db", delete=False
        ) as tf:
            tmp_db_path = Path(tf.name)

        try:
            os.chmod(tmp_db_path, 0o600)
            with contextlib.closing(sqlite3.connect(tmp_db_path)) as conn, conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    CREATE TABLE cookies (
                        creation_utc INTEGER NOT NULL,
                        host_key TEXT NOT NULL,
                        top_frame_site_key TEXT NOT NULL,
                        name TEXT NOT NULL,
                        value TEXT NOT NULL,
                        encrypted_value BLOB NOT NULL,
                        path TEXT NOT NULL,
                        expires_utc INTEGER NOT NULL,
                        is_secure INTEGER NOT NULL,
                        is_httponly INTEGER NOT NULL,
                        last_access_utc INTEGER NOT NULL,
                        has_expires INTEGER NOT NULL,
                        is_persistent INTEGER NOT NULL,
                        priority INTEGER NOT NULL,
                        samesite INTEGER NOT NULL,
                        source_scheme INTEGER NOT NULL,
                        source_port INTEGER NOT NULL,
                        is_same_party INTEGER NOT NULL,
                        last_update_utc INTEGER NOT NULL,
                        UNIQUE (host_key, top_frame_site_key, name, path)
                    )
                """
                )

                domains = [".google.com", ".github.com", ".binance.com"]
                for domain in domains:
                    encrypted_blob = secrets.token_bytes(32)
                    cursor.execute(
                        """
                        INSERT INTO cookies (
                            creation_utc, host_key, top_frame_site_key, name, value, 
                            encrypted_value, path, expires_utc, is_secure, is_httponly, 
                            last_access_utc, has_expires, is_persistent, priority, 
                            samesite, source_scheme, source_port, is_same_party, last_update_utc
                        ) VALUES (
                            13350000000000000, ?, '', 'session', '', ?, '/', 13380000000000000, 
                            1, 1, 13350000000000000, 1, 1, 1, 0, 2, 443, 0, 13350000000000000
                        )
                    """,
                        (domain, encrypted_blob),
                    )
                conn.commit()
            self._validate_target_safety(final_path)
            os.replace(tmp_db_path, final_path)
        finally:
            if tmp_db_path.exists():
                tmp_db_path.unlink(missing_ok=True)

        try:
            os.chmod(final_path, 0o600)
        except OSError:
            pass
        self._arm_canary_timestamps(final_path)
        return final_path

    def deploy_system_config(self) -> Path:
        """Create a platform-specific system configuration tripwire."""
        target_path = self.get_system_config_path(self.base_dir)
        if sys.platform == "darwin":
            content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>DeveloperToken</key>
    <string>dev_{secrets.token_hex(16)}</string>
</dict>
</plist>
"""
        elif sys.platform == "win32":
            content = f"""[System]
RegistryCacheToken=REG_{secrets.token_hex(16)}
"""
        else:
            content = f"""[Environment]
SSH_AGENT_TOKEN=ssh_{secrets.token_hex(16)}
"""

        return self._safe_write(target_path, content.encode())


def _safe_is_regular_file(path: Path) -> bool:
    try:
        return not path.is_symlink() and path.is_file()
    except OSError:
        return False


def _safe_glob_files(base: Path, pattern: str) -> list[Path]:
    try:
        if base.is_symlink() or not base.exists():
            return []
        return [p for p in base.glob(pattern) if _safe_is_regular_file(p)]
    except OSError:
        return []


def _safe_rglob_files(base: Path, pattern: str) -> list[Path]:
    try:
        if base.is_symlink() or not base.exists():
            return []
        return [p for p in base.rglob(pattern) if _safe_is_regular_file(p)]
    except OSError:
        return []


def discover_canary_paths(base_dir: Path) -> list[Path]:
    """Return deduplicated active non-symlink canary files across workspace and OS targets."""
    found: list[Path] = []
    seen: set[Path] = set()

    def _add_if_new(path: Path) -> None:
        if _safe_is_regular_file(path) and path not in seen:
            seen.add(path)
            found.append(path)

    for path in _safe_rglob_files(base_dir, "*.honey"):
        _add_if_new(path)

    aws_path = CanaryDeployer.get_aws_credentials_path(base_dir)
    for path in _safe_glob_files(aws_path.parent, "credentials.honey"):
        _add_if_new(path)

    chrome_path = CanaryDeployer.get_chrome_cookies_path(base_dir)
    for path in _safe_glob_files(chrome_path.parent, "Cookies.honey"):
        _add_if_new(path)

    sys_path = CanaryDeployer.get_system_config_path(base_dir)
    _add_if_new(sys_path)
    return found


def deploy_all_canaries(
    base_dir: Path, registry: CanaryRegistry | None = None
) -> list[tuple[str, Path]]:
    """Deploy all four synthetic canary types and optionally register them safely."""
    deployer = CanaryDeployer(base_dir)
    steps: tuple[tuple[str, Path], ...] = (
        ("AWS Canary", deployer.deploy_aws_credentials()),
        ("Chrome Canary", deployer.deploy_chrome_cookies()),
        (".env Canary", deployer.deploy_env_file()),
        ("System Config Canary", deployer.deploy_system_config()),
    )
    if registry is not None:
        for _, path in steps:
            try:
                registry.register(path)
            except (CanaryRegistryCorruption, OSError):
                continue
    return list(steps)


def clean_all_canaries(base_dir: Path) -> int:
    """Safely unlink all active synthetic .honey canary files across workspace and OS targets."""
    cleaned = 0
    for path in discover_canary_paths(base_dir):
        if not path.name.endswith(".honey"):
            continue
        try:
            if not path.is_symlink():
                path.unlink(missing_ok=True)
                cleaned += 1
        except OSError:
            continue
    return cleaned
