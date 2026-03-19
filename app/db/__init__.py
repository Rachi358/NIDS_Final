"""
app/db — database persistence subpackage
-----------------------------------------
Provides :class:`~app.db.alerts.AlertSystem`, the SQLite-backed alert
storage engine with automatic intelligence triggers.
"""

from .alerts import AlertSystem  # noqa: F401

__all__ = ["AlertSystem"]
