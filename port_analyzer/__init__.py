"""
FortiHash Port Analyzer
=======================
Módulo de auditoría de puertos y archivos sospechosos.

Uso:
    from port_analyzer import scan_listening_ports, detect_unused_files
"""

from .known_ports import KNOWN_PORTS, CATEGORY_LABELS, RISK_LABELS
from .heuristics import evaluate_port

# Importación lazy de scanner (requiere psutil instalado)
def __getattr__(name):
    if name in ("scan_listening_ports", "detect_unused_files"):
        from . import scanner
        return getattr(scanner, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__version__ = "1.0.0"
__all__ = [
    "scan_listening_ports",
    "detect_unused_files",
    "KNOWN_PORTS",
    "CATEGORY_LABELS",
    "RISK_LABELS",
    "evaluate_port",
]