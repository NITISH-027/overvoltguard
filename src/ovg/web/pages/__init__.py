"""HTML for the pages. Shells only: every number is filled in by ui.js from /api/* (see web/__init__.py).

The public names are the same as when this was one file: landing, demo, arena, dashboard, results, listing_incidents,
incident, manage, directory."""

from .admin import directory, incident, listing_incidents, manage
from .app import arena, dashboard, demo, results
from .common import ic, shell
from .landing import landing

__all__ = [
    "arena",
    "dashboard",
    "demo",
    "directory",
    "ic",
    "incident",
    "landing",
    "listing_incidents",
    "manage",
    "results",
    "shell",
]
