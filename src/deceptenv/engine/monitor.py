import asyncio
import logging
import os
import stat
import time
from pathlib import Path
from typing import Any, Callable, Coroutine, Optional, Tuple

from deceptenv.canary.registry import CanaryRegistry
from deceptenv.platform import get_platform_adapter

logger = logging.getLogger(__name__)

_MAX_QUEUE_SIZE = 1024
_MAX_DEBOUNCE_ENTRIES = 1024


class CanaryMonitor:
    """High-throughput async filesystem polling loop for true read-access tripwires."""

    def __init__(
        self,
        directory: Path,
        registry: CanaryRegistry,
        *,
        include_platform_targets: bool = False,
    ) -> None:
        self.directory = directory
        self.registry = registry
        self.platform = get_platform_adapter()
        self._queue: Optional[asyncio.Queue[Path]] = None
        self.debouncer: dict[Path, float] = {}
        self.debounce_seconds = 1.0

        canary_set: set[Path] = {
            path.resolve()
            for path in self.registry.get_all_paths()
            if not path.is_symlink()
        }
        if include_platform_targets:
            canary_set.update(
                path.resolve()
                for path in self.platform.get_target_canary_paths().values()
                if not path.is_symlink()
            )
        self.canary_paths = list(canary_set)
        self._stat_cache: dict[Path, Tuple[int, int]] = {}
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._paused: bool = False
        self._needs_resync: bool = False

    @property
    def queue(self) -> asyncio.Queue[Path]:
        """Lazily create a bounded asyncio.Queue inside a running event loop (Python 3.9 safe)."""
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=_MAX_QUEUE_SIZE)
        return self._queue

    def set_paused(self, paused: bool) -> None:
        """Pause or resume filesystem event emission cleanly without false-triggering on self-ops."""
        if not paused and self._paused:
            self._needs_resync = True
        self._paused = paused

    def _refresh_baselines(self) -> None:
        """Sync registered paths, drain queued items, and re-arm current timestamps."""
        self._sync_registered_paths()
        for path in self.canary_paths:
            try:
                if path.exists() and not path.is_symlink():
                    self._stat_cache[path] = self._arm_path(path)
                else:
                    self._stat_cache.pop(path, None)
            except OSError:
                pass
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
                self.queue.task_done()
            except asyncio.QueueEmpty:
                break
        self._needs_resync = False

    def _sync_registered_paths(self) -> None:
        """Include any newly registered regular canaries without dropping existing targets."""
        known = set(self.canary_paths)
        for path in self.registry.get_all_paths():
            if path.is_symlink():
                continue
            resolved = path.resolve()
            if resolved not in known:
                known.add(resolved)
                self.canary_paths.append(resolved)

    @staticmethod
    def _arm_path(path: Path) -> Tuple[int, int]:
        """Ensure st_atime < st_mtime on regular files (never touching symlink targets)."""
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to arm non-regular canary path: {path}")
        if st.st_atime_ns >= st.st_mtime_ns:
            atime_ns = max(0, st.st_mtime_ns - 10_000_000_000)
            os.utime(path, ns=(atime_ns, st.st_mtime_ns))
            st = os.lstat(path)
        return (st.st_atime_ns, st.st_mtime_ns)

    async def _poll_access(self) -> None:
        """Polls st_atime_ns and st_mtime_ns for zero-privilege read/tamper detection."""
        self._sync_registered_paths()
        logger.debug(
            f"Monitor checking {len(self.canary_paths)} paths: {self.canary_paths}"
        )
        for path in self.canary_paths:
            try:
                if path.exists() and not path.is_symlink():
                    self._stat_cache[path] = self._arm_path(path)
            except OSError:
                pass

        while True:
            if self._paused:
                await asyncio.sleep(0.01)
                continue
            if self._needs_resync:
                self._refresh_baselines()
            self._sync_registered_paths()
            for path in self.canary_paths:
                try:
                    if path.is_symlink():
                        logger.warning(
                            f"Symlink tamper detected on canary target {path}; skipping utime."
                        )
                        continue
                    if not path.exists():
                        self._stat_cache.pop(path, None)
                        continue
                    st = os.lstat(path)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    current_atime = st.st_atime_ns
                    current_mtime = st.st_mtime_ns
                    cached = self._stat_cache.get(path)

                    if cached is not None:
                        cached_atime, cached_mtime = cached
                        if (
                            current_atime > cached_atime
                            or current_mtime != cached_mtime
                        ):
                            logger.debug(
                                f"Access/modification detected on {path}: "
                                f"atime {cached_atime}->{current_atime}, "
                                f"mtime {cached_mtime}->{current_mtime}"
                            )
                            self._stat_cache[path] = self._arm_path(path)
                            try:
                                self.queue.put_nowait(path)
                            except asyncio.QueueFull:
                                logger.warning(
                                    "Monitor event queue full; dropping duplicate burst."
                                )
                    else:
                        self._stat_cache[path] = self._arm_path(path)
                except OSError:
                    pass
            await asyncio.sleep(0.01)

    def _on_mitigation_done(self, task: asyncio.Task[None]) -> None:
        self._active_tasks.discard(task)
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.error(f"Mitigation callback failed: {exc}")

    async def _process_events(
        self, mitigator_callback: Callable[[int, Path], Coroutine[Any, Any, None]]
    ) -> None:
        while True:
            full_path = await self.queue.get()
            try:
                now = time.time()
                if len(self.debouncer) > _MAX_DEBOUNCE_ENTRIES:
                    self.debouncer = {
                        k: v
                        for k, v in self.debouncer.items()
                        if now - v < self.debounce_seconds
                    }
                last_seen = self.debouncer.get(full_path, 0.0)
                if now - last_seen < self.debounce_seconds:
                    continue

                self.debouncer[full_path] = now

                try:
                    triggering_pid = self.platform.find_pid_accessing_file(full_path)
                except Exception as e:
                    logger.warning(f"PID attribution error for {full_path}: {e}")
                    continue

                if triggering_pid:
                    task = asyncio.create_task(
                        mitigator_callback(triggering_pid, full_path)
                    )
                    self._active_tasks.add(task)
                    task.add_done_callback(self._on_mitigation_done)
                else:
                    logger.warning(f"Could not attribute PID for read on {full_path}")
            finally:
                self.queue.task_done()

    async def start(
        self, mitigator_callback: Callable[[int, Path], Coroutine[Any, Any, None]]
    ) -> None:
        """Start the async polling loop to monitor read-access events."""
        logger.info("Starting read-access monitor on deployed canaries.")

        poll_task = asyncio.create_task(self._poll_access())
        process_task = asyncio.create_task(self._process_events(mitigator_callback))

        try:
            await asyncio.gather(poll_task, process_task)
        except asyncio.CancelledError:
            pass
        finally:
            poll_task.cancel()
            process_task.cancel()
            for task in list(self._active_tasks):
                task.cancel()
            await asyncio.gather(
                poll_task, process_task, *self._active_tasks, return_exceptions=True
            )
