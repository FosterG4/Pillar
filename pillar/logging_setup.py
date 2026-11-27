"""Structured logging with automatic secret redaction."""

from __future__ import annotations

import logging
import re
import sys

from pillar.config import Settings

_SECRET_PATTERNS = [
    re.compile(r"(?i)(auth[-_]?key|api[-_]?key|token)\s*[=:]\s*\S+"),
]


class SecretRedactingFilter(logging.Filter):
    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self._secrets = [
            s
            for s in (
                settings.malwarebazaar_auth_key.get_secret_value(),
                settings.otx_api_key.get_secret_value(),
                settings.api_token.get_secret_value(),
            )
            if s
        ]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for secret in self._secrets:
            if secret in msg:
                msg = msg.replace(secret, "<redacted>")
        for pattern in _SECRET_PATTERNS:
            msg = pattern.sub(r"\1=<redacted>", msg)
        record.msg = msg
        record.args = ()
        return True


def setup_logging(settings: Settings, level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.addFilter(SecretRedactingFilter(settings))
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[handler],
    )


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
