"""
config/settings.py
------------------
Centralised, environment-driven configuration for the NIDS system.

All runtime parameters are read from a ``.env`` file (or actual environment
variables) via *python-dotenv*.  Hardcoded values serve only as sensible
defaults so the system works out-of-the-box without a ``.env`` file.

Usage::

    from config import settings

    ids = IntrusionDetectionSystem(
        interface=settings.INTERFACE,
        dashboard_port=settings.DASHBOARD_PORT,
    )
"""

import os
import logging
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Load .env (silently ignored if the file is absent)
# ---------------------------------------------------------------------------
try:
    from dotenv import load_dotenv
    _env_path = Path(__file__).resolve().parent.parent / ".env"
    load_dotenv(dotenv_path=_env_path)
except ImportError:
    pass   # python-dotenv not installed; fall back to OS environment only

logger = logging.getLogger("NIDS.config")

# ---------------------------------------------------------------------------
# Project root (two levels up from this file)
# ---------------------------------------------------------------------------
_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class _Settings:
    """Immutable settings object populated from environment variables."""

    # ── Network capture ───────────────────────────────────────────────────
    INTERFACE: str = field(
        default_factory=lambda: os.getenv(
            "NIDS_INTERFACE", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card"
        )
    )

    # ── Flow processing ───────────────────────────────────────────────────
    FLOW_TIMEOUT: float = field(
        default_factory=lambda: float(os.getenv("NIDS_FLOW_TIMEOUT", "2"))
    )

    # ── Dashboard ─────────────────────────────────────────────────────────
    DASHBOARD_HOST: str = field(
        default_factory=lambda: os.getenv("NIDS_HOST", "0.0.0.0")
    )
    DASHBOARD_PORT: int = field(
        default_factory=lambda: int(os.getenv("NIDS_PORT", "5000"))
    )

    # ── Logging ───────────────────────────────────────────────────────────
    LOG_LEVEL: str = field(
        default_factory=lambda: os.getenv("NIDS_LOG_LEVEL", "INFO")
    )
    LOG_FILE: str = field(
        default_factory=lambda: os.getenv(
            "NIDS_LOG_FILE", str(_ROOT / "logs" / "ids_alerts.log")
        )
    )

    # ── Database ──────────────────────────────────────────────────────────
    DB_PATH: str = field(
        default_factory=lambda: os.getenv(
            "NIDS_DB_PATH", str(_ROOT / "logs" / "nids_alerts.db")
        )
    )

    # ── ML Models ────────────────────────────────────────────────────────
    MODEL_PATH: str = field(
        default_factory=lambda: os.getenv(
            "NIDS_MODEL_PATH", str(_ROOT / "models" / "rf_nids_model.pkl")
        )
    )
    SCALER_PATH: str = field(
        default_factory=lambda: os.getenv(
            "NIDS_SCALER_PATH", str(_ROOT / "models" / "scaler.pkl")
        )
    )

    # ── Detection thresholds ──────────────────────────────────────────────
    PORTSCAN_THRESHOLD: int = field(
        default_factory=lambda: int(os.getenv("NIDS_PORTSCAN_THRESHOLD", "15"))
    )
    PORTSCAN_WINDOW: int = field(
        default_factory=lambda: int(os.getenv("NIDS_PORTSCAN_WINDOW", "3"))
    )

    def __post_init__(self):
        logger.debug("Settings loaded: port=%d  interface=%s", self.DASHBOARD_PORT, self.INTERFACE)


# ---------------------------------------------------------------------------
# Public singleton
# ---------------------------------------------------------------------------
settings = _Settings()
