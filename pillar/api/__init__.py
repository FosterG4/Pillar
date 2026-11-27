"""REST API for the Pillar agent (cPanel/WHM plugin and PHP sensor backend)."""

from __future__ import annotations

from pillar.api.app import create_app

__all__ = ["create_app"]
