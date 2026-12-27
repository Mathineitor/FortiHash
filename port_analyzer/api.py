"""
Endpoints FastAPI para integrar el port analyzer.
Incluye metadatos extendidos desde /proc/<pid>/ y detección Mini-EDR.
"""

from fastapi import Request, HTTPException
import logging

from .scanner import scan_listening_ports, detect_unused_files
from .known_ports import KNOWN_PORTS

logger = logging.getLogger("fortihash.ports")


def register_port_routes(app):

    @app.get("/api/system/ports", tags=["Auditoría de Sistema"])
    def api_scan_ports(request: Request):
        result = scan_listening_ports()
        if result.get("status") == "error":
            logger.error(f"IP: {request.client.host} - {result.get('detail')}")
            raise HTTPException(status_code=500, detail=result.get("detail"))
        logger.info(
            f"IP: {request.client.host} - Escaneo: {result['total_listening']} puertos, "
            f"{len(result['alerts'])} alertas, {result['stats']['critical']} críticos."
        )
        return result

    @app.get("/api/system/ports/detail", tags=["Auditoría de Sistema"])
    def api_scan_ports_detail(request: Request):
        """Endpoint detallado con metadatos completos de procesos."""
        result = scan_listening_ports()
        if result.get("status") == "error":
            logger.error(f"IP: {request.client.host} - {result.get('detail')}")
            raise HTTPException(status_code=500, detail=result.get("detail"))
        return result

    @app.get("/api/system/ports/stats", tags=["Auditoría de Sistema"])
    def api_port_stats(request: Request):
        """Estadísticas resumidas con conteo por severidad."""
        result = scan_listening_ports()
        if result.get("status") == "error":
            raise HTTPException(status_code=500, detail=result.get("detail"))
        return {
            "total_ports": result["total_listening"],
            "by_verdict": {
                "critical": result["stats"]["critical"],
                "suspicious": result["stats"]["suspicious"],
                "legit": result["stats"]["legit"],
                "known": result["stats"]["known"],
                "unknown": result["stats"]["unknown"],
            },
            "alerts_count": len(result["alerts"]),
            "by_severity": {
                "CRITICAL": sum(1 for a in result["alerts"] if a.get("level") == "critical"),
                "HIGH": sum(1 for a in result["alerts"] if a.get("level") == "warning"),
                "MEDIUM": sum(1 for a in result["alerts"] if len(a.get("reasons", [])) > 0 and "temporal" in str(a.get("reasons", [])).lower()),
                "LOW": sum(1 for a in result["alerts"] if a.get("level") == "info"),
            }
        }

    @app.get("/api/system/suspicious-files", tags=["Auditoría de Sistema"])
    def api_scan_files(request: Request):
        try:
            files = detect_unused_files()
            logger.info(f"IP: {request.client.host} - {len(files)} archivos sospechosos detectados.")
            return {"status": "success", "files": files, "count": len(files)}
        except Exception as e:
            logger.error(f"Error al buscar archivos: {str(e)}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/system/ports/db-stats", tags=["Auditoría de Sistema"])
    def api_db_stats():
        by_os = {"windows": 0, "linux": 0, "both": 0}
        by_risk = {"safe": 0, "review": 0, "danger": 0}
        for info in KNOWN_PORTS.values():
            by_os[info["os"]] = by_os.get(info["os"], 0) + 1
            by_risk[info["risk"]] = by_risk.get(info["risk"], 0) + 1
        return {
            "total_known_ports": len(KNOWN_PORTS),
            "by_os": by_os,
            "by_risk": by_risk,
        }