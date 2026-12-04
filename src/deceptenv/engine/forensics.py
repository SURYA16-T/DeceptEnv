import ipaddress
import logging
import os
import re

import psutil
from pydantic import BaseModel, Field

from deceptenv.config import SecurityConfig
from deceptenv.platform import get_platform_adapter

logger = logging.getLogger(__name__)

_MAX_IOC_ITEMS = 100
_MAX_IOC_LEN = 512
_MAX_CMDLINE_ARGS = 32
_MAX_LINEAGE_DEPTH = 64


def _clean_text(value: str, max_len: int = _MAX_IOC_LEN) -> str:
    """Strip ASCII control chars and clamp string length for safe report rendering."""
    cleaned = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in value)
    return cleaned[:max_len]


class ProcessInfo(BaseModel):
    pid: int
    ppid: int
    name: str
    cmdline: list[str]


class NetworkConnection(BaseModel):
    ip: str
    port: int
    state: str


class ForensicReport(BaseModel):
    lineage: list[ProcessInfo] = Field(default_factory=list)
    network_sockets: list[NetworkConnection] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    extracted_ips: list[str] = Field(default_factory=list)
    extracted_base64: list[str] = Field(default_factory=list)


class ForensicsExtractor:
    """Bounded, safe extraction of process information to prevent DoS and log poisoning."""

    URL_REGEX = re.compile(
        rb"https?://(?:[-\w.:@/?#=&+~!$,;]|(?:%[\da-fA-F]{2})){1,512}"
    )
    IP_REGEX = re.compile(rb"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
    B64_REGEX = re.compile(
        rb"(?:[A-Za-z0-9+/]{4}){10,128}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
    )

    def __init__(self, config: SecurityConfig) -> None:
        self.config = config
        self.platform = get_platform_adapter()

    def dump_memory(self, pid: int) -> bytes:
        """
        Extract memory safely within bounded size limits (`config.max_forensic_dump_size_bytes`).
        """
        logger.info(f"Initiating bounded memory dump for PID {pid}")
        max_bytes = self.config.max_forensic_dump_size_bytes

        mem_buffer = bytearray()
        if os.name != "posix" or pid <= 0:
            return bytes(mem_buffer)

        try:
            maps_path = f"/proc/{pid}/maps"
            mem_path = f"/proc/{pid}/mem"

            if (
                not os.path.exists(maps_path)
                or not os.path.exists(mem_path)
                or os.path.islink(maps_path)
                or os.path.islink(mem_path)
            ):
                return bytes(mem_buffer)

            regions: list[tuple[int, int]] = []
            with open(maps_path, "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].startswith("r"):
                        if len(parts) >= 6 and parts[5] in (
                            "[vvar]",
                            "[vdso]",
                            "[vsyscall]",
                        ):
                            continue
                        try:
                            addr_range = parts[0].split("-")
                            start = int(addr_range[0], 16)
                            end = int(addr_range[1], 16)
                        except (ValueError, IndexError):
                            continue
                        if end > start:
                            regions.append((start, end))

            with open(mem_path, "rb") as mem_file:
                for start, end in regions:
                    if len(mem_buffer) >= max_bytes:
                        break

                    size_to_read = min(end - start, max_bytes - len(mem_buffer))
                    try:
                        mem_file.seek(start)
                        chunk = mem_file.read(size_to_read)
                        if chunk:
                            mem_buffer.extend(chunk)
                    except (OSError, ValueError):
                        continue

        except (PermissionError, IOError, OSError, ProcessLookupError) as e:
            logger.debug(f"Failed to read memory for PID {pid}: {e}")

        return bytes(mem_buffer)

    def extract_lineage(self, pid: int) -> list[ProcessInfo]:
        """Get bounded process tree lineage to trace back to the root infostealer."""
        lineage_pids = self.platform.get_process_lineage(pid)[:_MAX_LINEAGE_DEPTH]
        infos: list[ProcessInfo] = []
        for p in [pid] + lineage_pids:
            try:
                proc = psutil.Process(p)
                raw_cmd = proc.cmdline()[:_MAX_CMDLINE_ARGS]
                infos.append(
                    ProcessInfo(
                        pid=proc.pid,
                        ppid=proc.ppid(),
                        name=_clean_text(proc.name(), 128),
                        cmdline=[_clean_text(arg) for arg in raw_cmd],
                    )
                )
            except psutil.Error:
                continue
        return infos

    @staticmethod
    def _valid_ipv4(raw_ip: str) -> bool:
        try:
            ipaddress.IPv4Address(raw_ip)
            return True
        except ValueError:
            return False

    def capture_snapshot(self, pid: int) -> ForensicReport:
        report = ForensicReport()
        report.lineage = self.extract_lineage(pid)

        try:
            proc = psutil.Process(pid)
            conns = proc.net_connections(kind="inet")[:_MAX_IOC_ITEMS]
            for c in conns:
                if c.raddr:
                    report.network_sockets.append(
                        NetworkConnection(
                            ip=c.raddr.ip, port=c.raddr.port, state=c.status
                        )
                    )
        except psutil.Error:
            pass

        mem = self.dump_memory(pid)
        if mem:
            urls = sorted(
                {
                    u.decode("utf-8", errors="ignore")[:_MAX_IOC_LEN]
                    for u in self.URL_REGEX.findall(mem)
                }
            )[:_MAX_IOC_ITEMS]
            raw_ips = {
                i.decode("utf-8", errors="ignore") for i in self.IP_REGEX.findall(mem)
            }
            ips = sorted(ip for ip in raw_ips if self._valid_ipv4(ip))[:_MAX_IOC_ITEMS]
            b64s = sorted(
                {
                    b.decode("utf-8", errors="ignore")[:_MAX_IOC_LEN]
                    for b in self.B64_REGEX.findall(mem)
                }
            )[:_MAX_IOC_ITEMS]

            report.extracted_urls = urls
            report.extracted_ips = ips
            report.extracted_base64 = b64s

        return report
