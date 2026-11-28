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
    """Redact every secret this process holds from every log record.

    The list must track ``Settings``: a secret that is missing from here leaks
    into logs, and a secret *removed* from ``Settings`` but still read here
    raises ``AttributeError`` at start-up. Both have happened. Today the server
    holds exactly two secrets — the API bearer token (presented by the cPanel
    plugins) and the optional hub bearer token. Feed credentials live on the
    hub, never here.
    """

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self._secrets = [
            s
            for s in (
                settings.api_token.get_secret_value(),
                settings.hub_token.get_secret_value(),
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
    """Install the redacting handler on the root logger.

    ``logging.basicConfig`` is a **no-op when the root logger already has a
    handler**, which is exactly the case in a process that embedded the agent
    (or under pytest). Relying on it silently skipped secret redaction, so the
    filter is attached here unconditionally: a secret must never reach a log
    line just because something configured logging first.
    """
    redacting = SecretRedactingFilter(settings)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in root.handlers:
        # Attach to existing handlers too: they are the ones that will emit.
        if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
            handler.addFilter(redacting)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        handler.addFilter(redacting)
        root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
