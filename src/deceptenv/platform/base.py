from __future__ import annotations

import logging
import os
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Callable

from deceptenv.exceptions import ProcessOwnershipViolation

logger = logging.getLogger(__name__)

_MAX_LINEAGE_DEPTH = 64


class PlatformAdapter(ABC):
    """Abstract Base Class defining secure OS primitives."""

    @staticmethod
    def _validate_target_pid(pid: int) -> None:
        """Reject kernel/init/process-group broadcast PIDs (e.g. -1, 0, 1 on POSIX)."""
        min_safe_pid = 2 if os.name == "posix" else 1
        if pid < min_safe_pid:
            raise ProcessOwnershipViolation(
                f"Refusing operation on invalid or system PID {pid}."
            )

    def get_target_canary_paths(self) -> dict[str, Path]:
        """Return a mapping of canary identifiers to their deployed Paths."""
        from deceptenv.canary.deployer import CanaryDeployer
        from deceptenv.config import load_config

        config = load_config()
        return {
            "aws_credentials": CanaryDeployer.get_aws_credentials_path(
                config.canary_directory
            ),
            "chrome_cookies": CanaryDeployer.get_chrome_cookies_path(
                config.canary_directory
            ),
            "system_config": CanaryDeployer.get_system_config_path(
                config.canary_directory
            ),
            "env_file": CanaryDeployer.get_env_file_path(config.canary_directory),
        }

    def _find_recent_user_pid(
        self,
        *,
        current_owner: int | str,
        owner_lookup: Callable[[int], int | str] | None = None,
        min_pid: int = 2,
    ) -> int | None:
        """Tier 2 heuristic attribution for short-lived reads within 5 seconds."""
        import psutil

        best_pid: int | None = None
        highest_time = 0.0
        current_time = time.time()
        excluded_pids = {
            os.getpid(),
            os.getppid(),
            *self.get_process_lineage(os.getpid()),
        }
        iter_attrs = (
            ["pid", "create_time", "status", "cmdline"]
            if owner_lookup is not None
            else ["pid", "uids", "create_time", "status", "cmdline"]
        )
        for p in psutil.process_iter(iter_attrs):
            try:
                pid = int(p.info.get("pid") or 0)
                create_time = p.info.get("create_time")
                status = p.info.get("status")
                cmdline = p.info.get("cmdline")

                if pid < min_pid or not create_time or pid in excluded_pids:
                    continue
                if status in (psutil.STATUS_STOPPED, psutil.STATUS_ZOMBIE):
                    continue
                if isinstance(cmdline, list) and any(
                    "multiprocessing.resource_tracker" in str(arg) for arg in cmdline
                ):
                    continue

                if owner_lookup is not None:
                    matches_owner = owner_lookup(pid) == current_owner
                else:
                    uids = p.info.get("uids")
                    matches_owner = bool(uids and uids.real == current_owner)

                if matches_owner and (current_time - float(create_time) < 5.0):
                    if float(create_time) > highest_time:
                        highest_time = float(create_time)
                        best_pid = pid
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

        if best_pid is not None:
            logger.warning(
                f"PID attribution via heuristic fallback (Tier 2): PID {best_pid}. "
                "Confidence: LOW — based on most-recently-spawned process within 5s window."
            )
        return best_pid

    @abstractmethod
    def find_pid_accessing_file(self, file_path: Path) -> int | None:
        """Find the PID of a process accessing the given file path."""

    @abstractmethod
    def freeze_pid(self, pid: int) -> bool:
        """Safely suspend a process ensuring it belongs to the current user."""

    @abstractmethod
    def resume_pid(self, pid: int) -> bool:
        """Safely resume a process ensuring it belongs to the current user."""

    def get_process_lineage(self, pid: int) -> list[int]:
        """Get the bounded, cycle-safe process tree lineage of a given PID."""
        import psutil

        if pid <= 0:
            return []

        lineage: list[int] = []
        seen: set[int] = {pid}
        try:
            proc = psutil.Process(pid)
            parent = proc.parent()
            while (
                parent and parent.pid not in seen and len(lineage) < _MAX_LINEAGE_DEPTH
            ):
                seen.add(parent.pid)
                lineage.append(parent.pid)
                parent = parent.parent()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return lineage

    @abstractmethod
    def get_process_owner(self, pid: int) -> int | str:
        """Retrieve the UID or SID of the process."""
        pass
