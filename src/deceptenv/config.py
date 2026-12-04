import ipaddress
import json
import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from deceptenv.exceptions import ConfigurationError

logger = logging.getLogger(__name__)

_FORBIDDEN_EXACT_ROOTS = {
    Path("/"),
    Path("/var"),
    Path("/private/var"),
}

_FORBIDDEN_TREE_ROOTS = (
    Path("/bin"),
    Path("/sbin"),
    Path("/etc"),
    Path("/private/etc"),
    Path("/usr"),
    Path("/System"),
    Path("/Library"),
    Path("/boot"),
    Path("/dev"),
    Path("/proc"),
    Path("/sys"),
)


def _anchored_path(anchor: str, posix_path: Path) -> Path:
    """Anchor a canonical POSIX deny-list path onto the resolved filesystem root."""
    rel = posix_path.as_posix().lstrip("/")
    return Path(anchor) / rel if rel else Path(anchor)


def _is_forbidden_resolved_path(resolved: Path) -> bool:
    """Return True when a resolved path points to an OS root or protected system tree."""
    anchor = resolved.anchor
    if anchor and resolved == Path(anchor):
        return True

    exact_roots = (
        {_anchored_path(anchor, root) for root in _FORBIDDEN_EXACT_ROOTS}
        if anchor
        else _FORBIDDEN_EXACT_ROOTS
    )
    if resolved in exact_roots:
        return True

    tree_roots = [
        _anchored_path(anchor, root) if anchor else root
        for root in _FORBIDDEN_TREE_ROOTS
    ]
    if sys.platform == "win32":
        for env_var in (
            "SystemRoot",
            "WINDIR",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMDATA",
        ):
            raw = os.environ.get(env_var, "").strip()
            if raw:
                tree_roots.append(Path(raw).resolve())

    return any(resolved == root or resolved.is_relative_to(root) for root in tree_roots)


_ALLOWED_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_BLOCKED_WEBHOOK_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata",
        "0.0.0.0",  # noqa: S104
        "localhost",
    }
)


class SecurityConfig(BaseModel):
    """
    Immutable configuration for the core engine.
    Utilizes Pydantic to enforce type safety, strict types, and frozen instances.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    canary_directory: Path = Field(
        ..., description="The base directory where tripwires will be deployed."
    )
    max_forensic_dump_size_bytes: int = Field(
        default=2 * 1024 * 1024,  # 2MB max
        ge=1,
        le=2 * 1024 * 1024,
        description="Maximum size in bytes for memory dumping to prevent DoS (max 2MB).",
    )
    mitigation_enabled: bool = Field(
        default=True,
        description="Whether to actively suspend processes that touch canaries.",
    )
    log_threshold: str = Field(
        default="WARNING", description="Logging threshold for the security engine."
    )
    slack_webhook_url: Optional[str] = Field(
        default=None,
        description="Optional webhook URL to dispatch forensic reports to.",
    )
    dashboard_auth_token: Optional[str] = Field(
        default=None,
        description="Bearer token for authenticating web dashboard API requests.",
    )

    @field_validator("canary_directory")
    @classmethod
    def resolve_and_secure_path(cls, v: Path) -> Path:
        """
        Reject user-planted symlinked roots, resolve canonical paths, and block critical OS trees.
        """
        if v.is_symlink() and v.as_posix() != "/tmp":  # noqa: S108
            raise ValueError(
                f"Cannot use symlink {v} as a canary directory for security."
            )

        resolved = v.resolve()

        if _is_forbidden_resolved_path(resolved):
            raise ValueError(
                f"Cannot use {resolved} as a canary directory for security."
            )

        return resolved

    @field_validator("log_threshold")
    @classmethod
    def validate_log_threshold(cls, v: str) -> str:
        """Restrict logging thresholds to standard Python logging level names."""
        normalized = v.upper()
        if normalized not in _ALLOWED_LOG_LEVELS:
            raise ValueError(f"Unsupported log_threshold: {v}")
        return normalized

    @field_validator("slack_webhook_url")
    @classmethod
    def validate_webhook_url(cls, v: Optional[str]) -> Optional[str]:
        """Validate that the Slack webhook URL is well-formed HTTPS without credentials or metadata targets."""
        if v is None:
            return v
        if any(ord(ch) < 32 or ch.isspace() for ch in v):
            raise ValueError(
                "Slack webhook URL cannot contain whitespace or control chars."
            )
        parsed = urlparse(v)
        if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
            raise ValueError("Slack webhook URL must use HTTPS with a valid host.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Slack webhook URL must not embed credentials.")
        host_lower = parsed.hostname.lower().strip("[]")
        if host_lower in _BLOCKED_WEBHOOK_HOSTS or host_lower.startswith("169.254."):
            raise ValueError(
                "Slack webhook URL cannot target link-local, loopback, or metadata hosts."
            )
        try:
            ip_obj = ipaddress.ip_address(host_lower)
            if (
                not ip_obj.is_global
                or ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                raise ValueError(
                    "Slack webhook URL cannot target non-public or internal IP hosts."
                )
        except ValueError as e:
            if "Slack webhook URL" in str(e):
                raise
        return v


def _load_trusted_json_config(config_path: Path) -> dict[str, Any]:
    """Load config JSON only when file is owned by user, non-symlink, non-world-writable, and bounded."""
    try:
        if config_path.is_symlink() or not config_path.exists():
            return {}
        st = os.lstat(config_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            return {}
        if os.name == "posix":
            if st.st_uid != os.getuid() or (st.st_mode & 0o002) != 0:
                logger.warning(
                    f"Ignoring untrusted config file permissions/owner on {config_path}"
                )
                return {}
        with open(config_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            logger.warning(f"Ignoring non-object config file {config_path}")
            return {}
        logger.info(f"Loaded configuration from {config_path}")
        return loaded
    except (json.JSONDecodeError, OSError) as e:
        logger.warning(f"Failed to parse config file {config_path}: {e}")
        return {}


def load_config() -> SecurityConfig:
    """
    Load configuration from multiple sources with priority:
    1. Config file (~/.config/deceptenv/config.json or ./deceptenv.json)
    2. Environment variables
    3. Defaults
    """
    config_search_paths = [
        Path.home() / ".config" / "deceptenv" / "config.json",
        Path(os.getcwd()) / "deceptenv.json",
        Path(os.getcwd()) / ".deceptenv.json",
    ]

    file_config: dict[str, Any] = {}
    for config_path in config_search_paths:
        loaded = _load_trusted_json_config(config_path)
        if loaded:
            file_config = loaded
            break

    raw_canary_dir = os.environ.get(
        "DECEPTENV_CANARY_DIR",
        file_config.get(
            "canary_directory",
            str(Path(os.getcwd()) / ".deceptenv_canaries"),
        ),
    )
    if not isinstance(raw_canary_dir, (str, Path)) or not str(raw_canary_dir).strip():
        raise ConfigurationError(
            "canary_directory must be a non-empty filesystem path."
        )

    raw_slack = os.environ.get(
        "SLACK_WEBHOOK_URL",
        file_config.get("slack_webhook_url"),
    )
    slack_url = (
        raw_slack.strip() if isinstance(raw_slack, str) and raw_slack.strip() else None
    )

    raw_token = os.environ.get(
        "DECEPTENV_DASHBOARD_TOKEN",
        file_config.get("dashboard_auth_token"),
    )
    auth_token = (
        raw_token.strip() if isinstance(raw_token, str) and raw_token.strip() else None
    )

    raw_dump_size = file_config.get("max_forensic_dump_size_bytes", 2 * 1024 * 1024)
    if isinstance(raw_dump_size, bool) or not isinstance(raw_dump_size, int):
        try:
            dump_size = int(raw_dump_size)
        except (TypeError, ValueError) as e:
            raise ConfigurationError(
                "max_forensic_dump_size_bytes must be an integer."
            ) from e
    else:
        dump_size = raw_dump_size

    raw_mit = file_config.get("mitigation_enabled", True)
    if not isinstance(raw_mit, bool):
        raise ConfigurationError("mitigation_enabled must be a boolean.")

    raw_log = file_config.get("log_threshold", "WARNING")
    if not isinstance(raw_log, str):
        raise ConfigurationError("log_threshold must be a string.")

    try:
        return SecurityConfig(
            canary_directory=Path(raw_canary_dir),
            slack_webhook_url=slack_url,
            dashboard_auth_token=auth_token,
            max_forensic_dump_size_bytes=dump_size,
            mitigation_enabled=raw_mit,
            log_threshold=raw_log,
        )
    except ValueError as e:
        raise ConfigurationError(f"Invalid configuration: {e}") from e
