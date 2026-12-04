import asyncio
import logging
import os
from typing import Optional

from deceptenv.engine.forensics import ForensicReport, ForensicsExtractor
from deceptenv.exceptions import MitigatorRaceConditionError, OSPrimitiveError
from deceptenv.platform import get_platform_adapter

logger = logging.getLogger(__name__)


class ThreatMitigator:
    """Race-condition-safe process freezing logic with strict self-harm & ownership guards."""

    def __init__(self, forensics: ForensicsExtractor) -> None:
        self.platform = get_platform_adapter()
        self.forensics = forensics
        self._action_lock: Optional[asyncio.Lock] = None

    def _get_lock(self) -> asyncio.Lock:
        """Lazily create the asyncio.Lock inside a running event loop (Python 3.9 safe)."""
        if self._action_lock is None:
            self._action_lock = asyncio.Lock()
        return self._action_lock

    async def freeze_threat(self, pid: int) -> Optional[ForensicReport]:
        """Safely suspend a process after verifying lineage and user ownership boundaries."""
        if isinstance(pid, bool) or not isinstance(pid, int):
            logger.error(f"Non-integer PID ({pid!r}) received by mitigator. Aborting.")
            return None
        min_safe_pid = 2 if os.name == "posix" else 1
        if pid < min_safe_pid:
            logger.error(
                f"Invalid or system PID ({pid}) received by mitigator. Aborting."
            )
            return None

        if pid == os.getpid():
            logger.error("Attempted to mitigate DeceptEnv itself. Aborting.")
            return None

        if pid == os.getppid() or pid in self.platform.get_process_lineage(os.getpid()):
            logger.error(
                "Attempted to mitigate parent shell or ancestor process. Aborting."
            )
            return None

        current_owner = (
            self.platform.get_process_owner(os.getpid())
            if os.name == "nt"
            else os.getuid()
        )
        if current_owner in (-1, "", None):
            logger.error("Could not determine current process owner. Aborting.")
            return None

        try:
            threat_owner = self.platform.get_process_owner(pid)
            if threat_owner in (-1, "", None) or threat_owner != current_owner:
                logger.error(
                    f"Threat PID {pid} owner verification failed ({threat_owner} != {current_owner}). Aborting."
                )
                return None
        except ProcessLookupError:
            logger.warning(f"Process {pid} exited before ownership check.")
            return None

        async with self._get_lock():
            try:
                mitigation_enabled = getattr(
                    getattr(self.forensics, "config", None),
                    "mitigation_enabled",
                    True,
                )
                if mitigation_enabled:
                    success = self.platform.freeze_pid(pid)
                    if not success:
                        raise MitigatorRaceConditionError(
                            f"Process {pid} exited before suspension could be applied."
                        )

                    logger.warning(f"Successfully suspended threat process: PID {pid}")
                else:
                    logger.warning(
                        f"Mitigation disabled in config; capturing forensics only for PID {pid}"
                    )

                try:
                    return self.forensics.capture_snapshot(pid)
                except Exception as e:
                    logger.warning(f"Forensics capture error for PID {pid}: {e}")
                    return ForensicReport()

            except OSPrimitiveError as e:
                logger.error(f"Failed to mitigate threat safely: {e}")
                raise
            except MitigatorRaceConditionError as e:
                logger.error(
                    f"Mitigator Race Condition: {e}. Trigger secondary cleanup."
                )
                return None
