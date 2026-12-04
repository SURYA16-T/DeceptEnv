import hashlib
import os
import stat
import threading
from pathlib import Path
from typing import Any, Dict

from deceptenv.exceptions import CanaryRegistryCorruption


class CanaryRegistry:
    """Thread-safe state manager for tracked canaries with symlink rejection."""

    def __init__(self) -> None:
        self._canaries: Dict[Path, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _compute_hash(self, path: Path) -> str:
        """Compute SHA-256 hash using O_NOFOLLOW when available to prevent symlink traversal."""
        sha256_hash = hashlib.sha256()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        f_obj = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise CanaryRegistryCorruption(
                    f"Refusing to register non-regular canary target: {path}"
                )
            f_obj = os.fdopen(fd, "rb")
            fd = -1
            for byte_block in iter(lambda: f_obj.read(4096), b""):
                sha256_hash.update(byte_block)
        finally:
            if f_obj is not None:
                f_obj.close()
            elif fd >= 0:
                os.close(fd)
        return sha256_hash.hexdigest()

    def register(self, path: Path) -> None:
        """Register a non-symlink canary path securely and preserve its armed timestamps."""
        if path.is_symlink():
            raise CanaryRegistryCorruption(
                f"Refusing to register symlink canary target: {path}"
            )
        with self._lock:
            resolved_path = path.resolve()
            if resolved_path in self._canaries:
                raise CanaryRegistryCorruption(
                    f"Canary {resolved_path} already registered."
                )

            st = os.lstat(resolved_path)
            if not stat.S_ISREG(st.st_mode):
                raise CanaryRegistryCorruption(
                    f"Refusing to register non-regular canary path: {resolved_path}"
                )
            file_hash = self._compute_hash(resolved_path)
            # Preserve armed atime/mtime so hashing on registration does not disarm APFS/relatime tripwires
            try:
                os.utime(resolved_path, ns=(st.st_atime_ns, st.st_mtime_ns))
            except OSError:
                pass
            self._canaries[resolved_path] = {"hash": file_hash}

    def is_canary(self, path: Path) -> bool:
        """Check if a given path is a registered canary."""
        if path.is_symlink():
            return False
        with self._lock:
            return path.resolve() in self._canaries

    def get_canary_metadata(self, path: Path) -> dict[str, Any]:
        """Retrieve metadata for a canary."""
        with self._lock:
            resolved = path.resolve()
            if resolved not in self._canaries:
                raise CanaryRegistryCorruption(f"Canary {resolved} is not tracked.")
            return self._canaries[resolved].copy()

    def unregister(self, path: Path) -> None:
        """Remove a canary from tracking."""
        with self._lock:
            resolved = path.resolve()
            if resolved in self._canaries:
                del self._canaries[resolved]

    def get_all_paths(self) -> list[Path]:
        """Return a list of all currently tracked canary paths."""
        with self._lock:
            return list(self._canaries.keys())
