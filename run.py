"""
run.py — SENTINEL NIDS entry point
------------------------------------
Starts the Network Intrusion Detection System.

Configuration is loaded from ``.env`` (or environment variables) via
:mod:`config.settings`.  Override any setting without touching code::

    NIDS_INTERFACE="eth0" NIDS_PORT=8080 python run.py

Usage::

    python run.py
"""

import logging
import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Configure logging before any other NIDS import so all loggers inherit
# ---------------------------------------------------------------------------
from config import settings  # loads .env automatically

LOG_LEVEL = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

log_dir = Path(settings.LOG_FILE).parent
log_dir.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),                         # console
        logging.FileHandler(settings.LOG_FILE, mode="a", encoding="utf-8"),  # file
    ],
)

logger = logging.getLogger("NIDS")
logger.info("SENTINEL NIDS v%s starting up…", "2.0.0")
logger.info("Interface : %s", settings.INTERFACE)
logger.info("Dashboard : http://localhost:%d", settings.DASHBOARD_PORT)
logger.info("DB path   : %s", settings.DB_PATH)
logger.info("Model     : %s", settings.MODEL_PATH)

# ---------------------------------------------------------------------------
# Start IDS
# ---------------------------------------------------------------------------
from app.core.ids import IntrusionDetectionSystem  # noqa: E402 (after logging setup)

if __name__ == "__main__":
    ids = IntrusionDetectionSystem(
        interface=settings.INTERFACE,
        flow_timeout=settings.FLOW_TIMEOUT,
        dashboard_port=settings.DASHBOARD_PORT,
    )
    ids.start()
