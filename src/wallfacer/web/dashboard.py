"""Zero-dependency read-only progress visualization dashboard HTML loader."""

from __future__ import annotations

from importlib.resources import files

DASHBOARD_HTML: str = (
    files("wallfacer.web")
    .joinpath("assets/dashboard.html")
    .read_text(encoding="utf-8")
)

__all__ = ["DASHBOARD_HTML"]
