"""
app — SENTINEL NIDS application package
-----------------------------------------
This is the top-level package for the Network Intrusion Detection System.

Sub-packages
~~~~~~~~~~~~
- :mod:`app.core`  — Packet capture, flow management, and ML-based detection
- :mod:`app.api`   — Flask REST API and dashboard routes
- :mod:`app.db`    — SQLite-backed alert storage with intelligence triggers

Quick start::

    from app.core import IntrusionDetectionSystem
    ids = IntrusionDetectionSystem()
    ids.start()
"""

__version__ = "2.0.0"
__author__  = "SENTINEL NIDS Team"
