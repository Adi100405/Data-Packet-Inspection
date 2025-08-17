"""Pure-Python Deep Packet Inspection (DPI) engine."""

from dpi_engine.models import (
    AppType,
    Connection,
    ConnectionState,
    DPIStats,
    FiveTuple,
    PacketAction,
    ParsedPacket,
    RawPacket,
    ThreadStats,
)
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
    SingleThreadedEngine,
)
from dpi_engine.report import (
    build_report_dict,
    format_terminal_report,
    write_json_report,
)

__version__ = "0.1.0"

__all__ = [
    "AppType",
    "Connection",
    "ConnectionState",
    "DPIStats",
    "EngineResult",
    "FiveTuple",
    "MultiThreadedEngine",
    "PacketAction",
    "ParsedPacket",
    "RawPacket",
    "SingleThreadedEngine",
    "ThreadStats",
    "__version__",
    "build_report_dict",
    "format_terminal_report",
    "write_json_report",
]
