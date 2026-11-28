"""The hub bearer token must never reach a log line.

The hub client authenticates with an optional bearer token. It also logs URLs,
and a careless refactor could log headers. Two layers protect it: the client
scrubs its own URLs, and :class:`~pillar.logging_setup.SecretRedactingFilter`
replaces the token value in every record it sees.
"""

from __future__ import annotations

import logging

from pillar.config import Settings
from pillar.logging_setup import SecretRedactingFilter, setup_logging

TOKEN = "test-token-not-a-real-credential-0000"


def test_the_filter_redacts_the_hub_token() -> None:
    settings = Settings(hub_token=TOKEN, _env_file=None)  # type: ignore[call-arg]
    filter_ = SecretRedactingFilter(settings)
    record = logging.LogRecord(
        name="t", level=logging.INFO, pathname="", lineno=1,
        msg="hub: fetching %s", args=(f"https://hub.test/x?token={TOKEN}",), exc_info=None,
    )
    assert filter_.filter(record) is True
    assert TOKEN not in record.getMessage()


def test_the_filter_redacts_a_header_dump() -> None:
    """An ``Authorization`` header must not slip through in a repr()."""
    settings = Settings(hub_token=TOKEN, api_token=TOKEN + "-api", _env_file=None)  # type: ignore[call-arg]
    filter_ = SecretRedactingFilter(settings)
    record = logging.LogRecord(
        name="t", level=logging.DEBUG, pathname="", lineno=1,
        msg="request headers: %s", args=({"Authorization": f"Bearer {TOKEN}"},), exc_info=None,
    )
    filter_.filter(record)
    assert TOKEN not in record.getMessage()


def test_the_filter_still_redacts_key_shaped_strings() -> None:
    """The pattern-based layer catches a token this process never loaded."""
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    filter_ = SecretRedactingFilter(settings)
    record = logging.LogRecord(
        name="t", level=logging.INFO, pathname="", lineno=1,
        msg="config: api_key=abcdef123456", args=(), exc_info=None,
    )
    filter_.filter(record)
    assert "abcdef123456" not in record.getMessage()
    assert "<redacted>" in record.getMessage()


def test_setup_logging_installs_the_filter_on_existing_handlers() -> None:
    """A handler that already existed must still redact.

    ``logging.basicConfig`` does nothing when the root logger already has a
    handler, so the original implementation silently skipped redaction in any
    process that configured logging first — an embedded agent, or pytest. That
    is a secret-leak bug, not a test detail: ``setup_logging`` now attaches the
    filter to whatever handlers root already has.
    """
    settings = Settings(hub_token=TOKEN, _env_file=None)  # type: ignore[call-arg]
    root = logging.getLogger()
    pre_existing = logging.StreamHandler()
    root.addHandler(pre_existing)
    try:
        setup_logging(settings)
        assert any(
            isinstance(f, SecretRedactingFilter) for f in pre_existing.filters
        ), "the pre-existing handler was left unredacted"

        record = logging.LogRecord(
            name="t", level=logging.INFO, pathname="", lineno=1,
            msg=f"token is {TOKEN}", args=(), exc_info=None,
        )
        for filter_ in pre_existing.filters:
            filter_.filter(record)
        assert TOKEN not in record.getMessage()
    finally:
        root.removeHandler(pre_existing)
