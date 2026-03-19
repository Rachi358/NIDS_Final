"""
app/core — NIDS engine subpackage
----------------------------------
Exposes the four core components of the intrusion detection pipeline:

- :class:`~app.core.capture.PacketCapture`   — live packet sniffing
- :class:`~app.core.flows.FlowManager`        — bidirectional flow tracking
- :class:`~app.core.engine.DetectionEngine`   — rule-based + ML detection
- :class:`~app.core.ids.IntrusionDetectionSystem` — top-level orchestrator
"""

from .capture import PacketCapture        # noqa: F401
from .flows   import FlowManager          # noqa: F401
from .engine  import DetectionEngine      # noqa: F401
from .ids     import IntrusionDetectionSystem  # noqa: F401

__all__ = [
    "PacketCapture",
    "FlowManager",
    "DetectionEngine",
    "IntrusionDetectionSystem",
]
