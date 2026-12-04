from __future__ import annotations

import logging
import os
import signal
from pathlib import Path

from deceptenv.exceptions import OSPrimitiveError, ProcessOwnershipViolation

from .base import PlatformAdapter

logger = logging.getLogger(__name__)


class LinuxAdapter(PlatformAdapter):
    """Linux specific OS primitives."""

    def get_process_owner(self, pid: int) -> int | str:
        """Parse /proc/[pid]/status for Uid."""
        if pid <= 0:
            return -1
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        parts = line.split()
                        if len(parts) > 1:
                            return int(parts[1])
        except (FileNotFoundError, PermissionError, ValueError) as e:
            logger.debug(f"Failed to read owner for PID {pid}: {e}")
            return -1
        return -1

    def find_pid_accessing_file(self, file_path: Path) -> int | None:
        """Iterate /proc/*/fd/* checking only our own processes."""
        current_uid = os.getuid()
        target_str = str(file_path.resolve())

        # TIER 1: Standard Descriptor Scanning
        try:
            for pid_str in os.listdir("/proc"):
                if not pid_str.isdigit():
                    continue
                pid = int(pid_str)
                if pid <= 1 or self.get_process_owner(pid) != current_uid:
                    continue

                fd_dir = f"/proc/{pid}/fd"
                try:
                    for fd in os.listdir(fd_dir):
                        fd_path = os.path.join(fd_dir, fd)
                        try:
                            target = os.readlink(fd_path)
                            if target == target_str:
                                return pid
                        except (FileNotFoundError, OSError):
                            continue
                except (FileNotFoundError, PermissionError):
                    continue
        except OSError as e:
            logger.debug(f"Error traversing /proc: {e}")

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
        """Send SIGSTOP using os.kill with strict PID & UID checking."""
        return self._send_signal(pid, signal.SIGSTOP)

    def resume_pid(self, pid: int) -> bool:
        """Send SIGCONT using os.kill with strict PID & UID checking."""
        return self._send_signal(pid, signal.SIGCONT)
