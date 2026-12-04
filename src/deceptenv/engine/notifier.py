import asyncio
import json
import logging
import ssl
import urllib.request
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from deceptenv.config import SecurityConfig
from deceptenv.engine.forensics import ForensicReport

logger = logging.getLogger(__name__)


def _sanitize_mrkdwn(text: str, max_len: int = 500) -> str:
    """Neutralize control chars, mrkdwn link spoofing, and code-block escapes."""
    clean = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text)
    clean = clean.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    clean = clean.replace("`", "'")
    return clean[:max_len]


class SlackNotifier:
    def __init__(self, config: SecurityConfig) -> None:
        self.webhook_url: Optional[str] = config.slack_webhook_url

    def _sync_post(self, payload: dict[str, Any]) -> None:
        if not self.webhook_url:
            return

        parsed = urlparse(self.webhook_url)
        if parsed.scheme != "https" or not parsed.netloc:
            logger.error("Refusing Slack dispatch to non-HTTPS webhook URL.")
            return

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310
            self.webhook_url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            with urllib.request.urlopen(req, timeout=5, context=ssl_ctx) as response:  # noqa: S310
                if response.status not in (200, 201, 204):
                    logger.error(f"Slack webhook failed with status {response.status}")
        except Exception as e:
            logger.error(f"Failed to send Slack alert: {e}")

    async def notify_incident(
        self, report: ForensicReport, pid: int, tripwire: Path
    ) -> None:
        """
        Construct a sanitized Slack Block Kit payload and dispatch it asynchronously.
        """
        if not self.webhook_url:
            return

        import os

        uid = os.getuid() if hasattr(os, "getuid") else "N/A"
        binary_path = _sanitize_mrkdwn(
            report.lineage[0].name if report.lineage else "Unknown", max_len=128
        )
        cmdline: list[str] = report.lineage[0].cmdline if report.lineage else []
        cmdline_str = _sanitize_mrkdwn(
            " ".join(cmdline) if cmdline else "Unknown", max_len=500
        )
        tripwire_str = _sanitize_mrkdwn(str(tripwire), max_len=300)

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "🚨 DeceptEnv Incident Mitigated",
                        "emoji": True,
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Offending PID:*\n{int(pid)}"},
                        {"type": "mrkdwn", "text": f"*User UID:*\n{uid}"},
                    ],
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Binary Path:*\n`{binary_path}`"},
                        {"type": "mrkdwn", "text": f"*Tripwire:*\n`{tripwire_str}`"},
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Command Line:*\n```{cmdline_str}```",
                    },
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "*Mitigation Status:*\n`SUSPEND` -> *FROZEN*",
                    },
                },
            ]
        }

        await asyncio.to_thread(self._sync_post, payload)
