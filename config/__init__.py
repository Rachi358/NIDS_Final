"""
config package
--------------
Centralised configuration for the NIDS system.
Import `settings` from this package to access all runtime parameters.

Example::

    from config import settings
    print(settings.DASHBOARD_PORT)
"""

from .settings import settings  # noqa: F401

__all__ = ["settings"]
