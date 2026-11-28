"""REST API for the Pillar agent (cPanel/WHM plugin and PHP sensor backend).

``create_app`` is imported lazily so modules that only need a stdlib-only
helper (for example ``pillar.api.watch_registry``, used by the CLI) do not
require the optional FastAPI dependency.
"""

from __future__ import annotations

from typing import Any

__all__ = ["create_app"]


def __getattr__(name: str) -> Any:
    if name == "create_app":
        from pillar.api.app import create_app

        return create_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
