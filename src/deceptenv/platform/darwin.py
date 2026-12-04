from __future__ import annotations

import logging
import os
import signal
from pathlib import Path

import psutil

from deceptenv.exceptions import OSPrimitiveError, ProcessOwnershipViolation

from .base import PlatformAdapter

logger = logging.getLogger(__name__)


class DarwinAdapter(PlatformAdapter):
    """macOS specific OS primitives using psutil."""

    def get_process_owner(self, pid: int) -> int | str:
        if pid <= 0:
            return -1
        try:
            p = psutil.Process(pid)
            return p.uids().real
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return -1

    def find_pid_accessing_file(self, file_path: Path) -> int | None:
        current_uid = os.getuid()
        target_str = str(file_path.resolve())

        # TIER 1: Standard Descriptor Scanning
        for p in psutil.process_iter(["pid", "uids"]):
            try:
                uids = p.info.get("uids")
                pid = int(p.info.get("pid") or 0)

                if not uids or pid <= 1 or uids.real != current_uid:
                    continue

                for f in p.open_files():
                    if f.path == target_str:
                        return pid
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

        # TIER 2: Shared heuristic fallback for short-lived access
        return self._find_recent_user_pid(current_owner=current_uid)

    def _verify_ownership(self, pid: int) -> None:
        self._validate_target_pid(pid)
        current_uid = os.getuid()
        owner = self.get_process_owner(pid)
        if owner != current_uid:
            raise ProcessOwnershipViolation(
                f"PID {pid} is owned by UID {owner}, not {current_uid}."
            )

    def _send_signal(self, pid: int, sig: signal.Signals) -> bool:
        self._verify_ownership(pid)
        try:
            os.kill(pid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError as e:
            raise OSPrimitiveError(f"Permission denied: {pid}") from e

    def freeze_pid(self, pid: int) -> bool:
        return self._send_signal(pid, signal.SIGSTOP)

    def resume_pid(self, pid: int) -> bool:
        return self._send_signal(pid, signal.SIGCONT)
