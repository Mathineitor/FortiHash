"""
Mini-EDR / Threat Hunter para FortiHash.
Escanea puertos escuchando y extrae metadatos reales desde /proc/<pid>/,
ademas de detectar patrones sospechosos en la linea de comandos.
"""

import sys
import os
import re
import hashlib
import socket  # restored for _decode_hex_addr IPv6 support
import json
import psutil
from typing import Dict, List, Optional
from pathlib import Path

from .known_ports import KNOWN_PORTS, CATEGORY_LABELS, RISK_LABELS
from .heuristics import evaluate_port
from app.security_events import log_port_alert


def _get_process_info(pid):
    """Obtiene info del proceso usando /proc/<pid>/ directo para hashes SHA-256 reales."""
    if pid is None or pid == 0 or pid < 0:
        return {"name": "Kernel/Sistema (requiere root)", "path": "", "username": "", "sha256": "", "cmdline": ""}

    try:
        # Leer desde /proc/<pid>/ directamente para obtener datos reales
        exe_path = ""
        cmdline = ""
        sha256 = ""
        username = ""

        # Ruta ejecutable
        exe_link = f"/proc/{pid}/exe"
        if os.path.exists(exe_link):
            try:
                exe_path = os.readlink(exe_link)
            except Exception:
                exe_path = ""

        # Línea de comandos
        cmdline_path = f"/proc/{pid}/cmdline"
        if os.path.exists(cmdline_path):
            try:
                with open(cmdline_path, "r", errors="replace") as f:
                    cmdline = f.read().replace("\0", " ").strip()
            except Exception:
                cmdline = ""

        # Hash SHA-256 del binario
        if exe_path and os.path.isfile(exe_path):
            try:
                sha256 = _file_sha256(exe_path)
            except Exception:
                sha256 = ""

        # Usuario propietario
        try:
            with open(f"/proc/{pid}/status", "r", errors="replace") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        # Tomar el primer UID (usuario efectivo)
                        uid_part = line.split()[1]
                        # Leer nombre de usuario desde /proc/<pid>/status
                        username = _uid_to_username(int(uid_part))
                        break
        except Exception:
            username = ""

        # Intentar nombre del proceso desde psutil como fallback
        name = ""
        try:
            import psutil as _psutil
            p = _psutil.Process(pid)
            name = p.name()
        except Exception:
            pass

        # Si no hay nombre, deducirlo de cmdline o exe
        if not name:
            name = os.path.basename(exe_path) if exe_path else "Desconocido"

        return {"name": name, "path": exe_path, "username": username, "sha256": sha256, "cmdline": cmdline}

    except Exception:
        return {"name": "Desconocido", "path": "", "username": "", "sha256": "", "cmdline": ""}


def _uid_to_username(uid):
    """Convierte UID a nombre de usuario leyendo /proc/1/status o usando pwd."""
    try:
        # Leer desde /proc/1/status para tener el mapeo UID->nombre
        # O intentar usar pwd module
        import pwd as _pwd
        return _pwd.getpwuid(uid).pw_name
    except Exception:
        return f"uid-{uid}"


def _file_sha256(filepath):
    """Calcula hash SHA-256 de un archivo."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def _detect_suspicious_cmdline(cmdline: str) -> Dict:
    """
    Detecta patrones sospechosos en la línea de comandos.
    Retorna {is_suspicious, severity, mitre_techniques, recommendation}.
    """
    reasons = []
    severity = "LOW"
    mitre_techniques = []

    if not cmdline:
        return {"is_suspicious": False, "severity": "LOW", "mitre_techniques": [], "recommendation": ""}

    cmdline_lower = cmdline.lower()

    # PATTERNS - reverse shells y conexiones sospechosas
    reverse_shell_patterns = [
        (r'bash\s+-i', 'T1059.001', 'Reverse shell bash interactiva', 'CRITICAL'),
        (r'nc\s+.*-e', 'T1048.003', 'Netcat reverse shell', 'CRITICAL'),
        (r'nc\s+-l', 'T1048.003', 'Netcat listen mode (potencial scanner)', 'HIGH'),
        (r'python\s+-c', 'T1059', 'Python command execution', 'HIGH'),
        (r'python\.py', 'T1059', 'Python script execution', 'HIGH'),
        (r'curl\s+.*\|\s*sh', 'T1059.001', 'Curl pipe to shell', 'CRITICAL'),
        (r'wget\s+.*\|\s*sh', 'T1059.001', 'Wget pipe to shell', 'CRITICAL'),
        (r'/bin/bash.*-c', 'T1059', 'Bash -c execution', 'HIGH'),
    ]

    for pattern, mitre_id, description, level in reverse_shell_patterns:
        if re.search(pattern, cmdline_lower):
            reasons.append(description)
            mitre_techniques.append(mitre_id)
            if level == 'CRITICAL':
                severity = 'CRITICAL'
            elif severity != 'CRITICAL':
                severity = 'HIGH'

    # PATTERNS - ejecución desde rutas temporales
    temp_paths = ['/tmp/', '/dev/shm/', '/var/tmp/']  # nosec B108
    for temp_path in temp_paths:
        if temp_path in cmdline_lower:
            reasons.append(f'Ejecución desde ruta temporal {temp_path}')
            mitre_techniques.append('T1036')  # Account Discovery / Legacy Microsoft
            if severity not in ('CRITICAL', 'HIGH'):
                severity = 'HIGH'

    # PATTERNS - base64 decode encodings (potenciales payloads ofuscados)
    if re.search(r'base64\s+-d', cmdline_lower):
        reasons.append('Decodificación base64 en línea de comandos (payload ofuscado)')
        mitre_techniques.append('T1059.001')
        if severity != 'CRITICAL':
            severity = 'HIGH'

    # PATTERNS - suspicious network tools
    suspicious_tools = [
        (r'nc\s+', 'T1048', 'Netcat usage'),
        (r'socat', 'T1048', 'Socat usage'),
        (r'rev', 'T1048', 'Reverse tunnel'),
    ]

    for pattern, mitre_id, description in suspicious_tools:
        if re.search(pattern, cmdline_lower):
            if description not in reasons:
                reasons.append(description)
                mitre_techniques.append(mitre_id)

    # Determinar recomendación accionable
    recommendation = _get_remediation_recommendation(severity, mitre_techniques, reasons)

    return {
        "is_suspicious": len(reasons) > 0,
        "severity": severity,
        "mitre_techniques": list(set(mitre_techniques)),
        "reasons": reasons,
        "recommendation": recommendation,
    }


def _get_remediation_recommendation(severity, mitre_techniques, reasons):
    """Genera una recomendación accionable para analistas SOC."""
    rec = f"Se detectaron {len(reasons)} indicador(es) sospechoso(s)"

    if severity == 'CRITICAL':
        rec += ": acción inmediata recomendada"
        if any('T1048' in m or 'T1059.001' in m for m in mitre_techniques):
            rec += " - Aislar el host inmediatamente y forensic del proceso"
        if any('T1059' in m for m in mitre_techniques):
            rec += " - Revisar comandos ejecutados por el usuario"
    elif severity == 'HIGH':
        rec += ": investigar inmediatamente"
        rec += " - Verificar legitimacy del proceso"
    elif severity == 'MEDIUM':
        rec += ": revisar en próxima ronda de auditoría"
    else:
        rec += ": registro para análisis histórico"

    if mitre_techniques:
        rec += f" (Técnicas MITRE: {', '.join(set(mitre_techniques))})"

    return rec


def _map_to_mitre(technique_ids: List[str]) -> str:
    """Formatea IDs de MITRE para display."""
    if not technique_ids:
        return "Ninguna"
    formatted = []
    for tid in technique_ids:
        # Mapeo simple a nombres leggibles
        name_map = {
            'T1059': 'Ej ejecución de comandos',
            'T1048': 'Exfiltración de datos',
            'T1036': 'Account Discovery',
            'T1059.001': 'Command Shell',
        }
        formatted.append(name_map.get(tid, tid))
    return ', '.join(set(formatted))


def _decode_hex_addr(addr_hex):
    """Decodifica 'IP:PUERTO' en hex little-endian de /proc/net/tcp."""
    ip_hex, port_hex = addr_hex.split(":")
    port = int(port_hex, 16)
    ip_bytes = bytes.fromhex(ip_hex)
    if len(ip_bytes) == 4:
        ip = ".".join(str(b) for b in reversed(ip_bytes))
    else:
        ip = socket.inet_ntop(socket.AF_INET6, ip_bytes)
    return ip, port


def _parse_proc_line(line, proto_type):
    parts = line.split()
    if len(parts) < 10:
        return None
    try:
        local_ip, local_port = _decode_hex_addr(parts[1])
        remote_ip, remote_port = _decode_hex_addr(parts[2])
    except Exception:
        return None
    return {
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "state": parts[3],
        "inode": int(parts[9]),
        "proto": proto_type,
    }


def _get_inode_pid_map():
    """Mapea inodes de sockets a PIDs via /proc/[pid]/fd/."""
    inode_map = {}
    try:
        for proc_dir in Path("/proc").iterdir():
            if not proc_dir.name.isdigit():
                continue
            fd_dir = proc_dir / "fd"
            if not fd_dir.exists():
                continue
            pid = int(proc_dir.name)
            try:
                for fd in fd_dir.iterdir():
                    try:
                        link = fd.readlink()
                        if link.startswith("socket:["):
                            inode = int(link[8:-1])
                            inode_map[inode] = pid
                    except (PermissionError, FileNotFoundError, ValueError):
                        continue
            except (PermissionError, FileNotFoundError):
                continue
    except Exception:
        pass
    return inode_map


def _read_proc_net():
    """Lee /proc/net/tcp y /proc/net/udp directamente."""
    results = []
    inode_pid = _get_inode_pid_map()

    for proto_label, path, listen_state in [
        ("TCP", "/proc/net/tcp", "0A"),  # 0A = LISTEN
        ("UDP", "/proc/net/udp", None),
    ]:
        try:
            with open(path, "r") as f:
                lines = f.readlines()[1:]
        except (FileNotFoundError, PermissionError):
            continue

        for line in lines:
            parsed = _parse_proc_line(line, proto_label)
            if not parsed:
                continue

            if proto_label == "TCP":
                if parsed["state"] != listen_state:
                    continue
            else:
                # UDP: solo los que NO tienen remote address
                if parsed["remote_port"] != 0:
                    continue

            pid = inode_pid.get(parsed["inode"], 0)
            results.append({
                "proto": proto_label,
                "local_ip": parsed["local_ip"],
                "local_port": parsed["local_port"],
                "pid": pid,
            })

    return results


# Apps de usuario conocidas que abren puertos altos como CLIENTE
# (Spotify, Steam, Discord, etc. hacen outbound connections que aparecen como LISTEN)
CLIENT_APPS = {
    "spotify", "steam", "discord", "telegram", "slack", "code",
    "chrome", "firefox", "brave", "thunderbird", "signal", "skype",
    "zoom", "teams", "obsidian", "transmission", "qbittorrent",
    "deluge", "thunder", "electron", "chromium", "vivaldi", "opera",
    "telegram-desktop", "signal-desktop", "whatsapp", "dropbox",
    "mega", "nextcloud", "owncloud", "steamwebhelper",
}


def _is_client_app(pid):
    """Detecta si el PID pertenece a una app de cliente conocida."""
    if not pid or pid <= 0:
        return False
    try:
        name = psutil.Process(pid).name().lower()
        return name in CLIENT_APPS or any(app in name for app in CLIENT_APPS)
    except Exception:
        return False


def scan_listening_ports(include_review=True):
    """
    Escanea servidores reales leyendo /proc/net directamente.
    Integra Mini-EDR: extrae metadatos reales desde /proc/<pid>/ y
    detecta patrones sospechosos en la línea de comandos.
    """
    listening = []
    debug_total = 0
    debug_filtered = 0

    # Intentar leer /proc/net primero (más confiable en Linux)
    try:
        listening = _read_proc_net()
    except Exception as e:
        # Fallback a psutil
        try:
            for conn in psutil.net_connections(kind="inet"):
                debug_total += 1
                if conn.type == socket.SOCK_STREAM and conn.status == "LISTEN":
                    listening.append({
                        "proto": "TCP",
                        "local_ip": conn.laddr.ip if conn.laddr else "0.0.0.0",  # nosec B104
                        "local_port": conn.laddr.port if conn.laddr else 0,
                        "pid": conn.pid or 0,
                    })
                elif conn.type == socket.SOCK_DGRAM and (not conn.raddr or not conn.raddr.ip):
                    listening.append({
                        "proto": "UDP",
                        "local_ip": conn.laddr.ip if conn.laddr else "0.0.0.0",  # nosec B104
                        "local_port": conn.laddr.port if conn.laddr else 0,
                        "pid": conn.pid or 0,
                    })
        except psutil.AccessDenied:
            return {"status": "error", "detail": "Permisos insuficientes. Ejecuta con sudo."}
        except Exception as e2:
            return {"status": "error", "detail": str(e2)}

    debug_total = len(listening)

    # Construir reporte con filtrado de apps cliente y Mini-EDR analysis
    ports_report = []
    alerts = []
    stats = {"known": 0, "unknown": 0, "critical": 0, "suspicious": 0, "legit": 0}
    seen = set()

    for entry in listening:
        port = entry["local_port"]
        ip = entry["local_ip"]
        pid = entry["pid"]
        proto = entry["proto"]

        # FILTRO PRINCIPAL: si es puerto alto Y el proceso es una app cliente
        # conocida (spotify, steam, discord, etc.), es un outbound socket,
        # NO un servidor real.
        if port > 32768 and _is_client_app(pid):
            debug_filtered += 1
            continue

        proc_info = _get_process_info(pid)
        process_name = proc_info["name"]
        process_path = proc_info["path"]
        sha256 = proc_info.get("sha256", "")
        cmdline = proc_info.get("cmdline", "")
        username = proc_info.get("username", "")

        # Detección de patrones sospechosos en cmdline (Mini-EDR)
        suspicious_analysis = _detect_suspicious_cmdline(cmdline)
        suspiciousness = suspicious_analysis["is_suspicious"]
        severity = suspicious_analysis["severity"]
        mitre_techniques = suspicious_analysis.get("mitre_techniques", [])
        scan_reasons = suspicious_analysis.get("reasons", [])

        # Dedupe
        dedupe_key = (port, proto, process_name)
        if dedupe_key in seen:
            debug_filtered += 1
            continue
        seen.add(dedupe_key)

        port_info = KNOWN_PORTS.get(port, {})
        is_known = bool(port_info)

        eval_result = evaluate_port(port, port_info or {}, process_name, process_path)
        verdict = eval_result["verdict"]
        score = eval_result["score"]
        reasons = eval_result["reasons"]

        # Combinar razones del scanner con las del Mini-EDR
        all_reasons = reasons + scan_reasons

        if is_known:
            stats["known"] += 1
        else:
            stats["unknown"] += 1

        if verdict == "critical":
            stats["critical"] += 1
        elif verdict == "suspicious":
            stats["suspicious"] += 1
        else:
            stats["legit"] += 1

        # Determinar verdict final considerando ambos análisis
        # Si el Mini-EDR detecta CRITICAL, sobrescribe
        final_verdict = verdict
        if severity == "CRITICAL":
            final_verdict = "critical"
        elif severity == "HIGH" and verdict not in ("critical",):
            final_verdict = "suspicious"
        elif severity == "MEDIUM" and verdict == "legit":
            final_verdict = "suspicious"

        # Log to SIEM for HIGH/CRITICAL detections
        if severity in ("HIGH", "CRITICAL"):
            try:
                log_port_alert(
                    request=None,
                    port=port,
                    process_name=process_name,
                    pid=pid,
                    sha256=sha256,
                    username=username,
                    mitre_techniques=mitre_techniques,
                    severity=severity,
                    reasons=all_reasons,
                    summary=f"{'🚨 CRÍTICO' if severity == 'CRITICAL' else '⚠️ ALERTA'}: Puerto {port} ({port_info.get('desc', 'Desconocido')}) "
                           f"ejecutado por {process_name} (PID: {pid}). "
                           f"Técnicas MITRE: {', '.join(set(mitre_techniques))}. "
                           f"{all_reasons[0] if all_reasons else ''}"
                )
            except Exception:
                pass  # Best-effort: never crash the scanner

        ports_report.append({
            "port": port,
            "ip": ip,
            "protocol": proto,
            "process": process_name,
            "process_path": process_path,
            "pid": pid,
            "is_known": is_known,
            "description": port_info.get("desc", "Puerto no registrado en la base de datos"),
            "category": CATEGORY_LABELS.get(port_info.get("cat", "other"), "❓ Desconocido"),
            "risk_level": RISK_LABELS.get(port_info.get("risk", "review"), ("⚠️ Revisar", "amber"))[0],
            "verdict": final_verdict,
            "score": score,
            "reasons": all_reasons,
            "mitre_techniques": mitre_techniques,
            "sha256": sha256,
            "username": username,
            "cmdline": cmdline,
            "needs_review": eval_result["needs_review"] or suspiciousness,
        })

    ports_report.sort(key=lambda x: (-x["score"], x["port"]))

    return {
        "status": "success",
        "os": "windows" if sys.platform.startswith("win") else "linux",
        "total_listening": len(ports_report),
        "stats": stats,
        "alerts": alerts,
        "ports": ports_report,
        "debug": {
            "raw_listening": debug_total,
            "filtered_out": debug_filtered,
            "real_servers": len(ports_report),
        }
    }


def detect_unused_files(watch_dirs=None):
    """Detecta archivos 'fuera de regla' en directorios comunes."""
    import os
    import re
    import time
    from pathlib import Path

    if watch_dirs is None:
        home = Path.home()
        watch_dirs = [str(home / "Downloads"), str(home / "Desktop")]
        if sys.platform.startswith("win"):
            watch_dirs += [str(Path(os.environ.get("TEMP", "C:/Temp")))]
        else:
            watch_dirs += ["/tmp", "/var/tmp"]  # nosec B108

    suspicious_files = []
    random_pattern = re.compile(r"^[a-zA-Z0-9]{12,}\.(exe|sh|bat|ps1|jar|py)$")

    for directory in watch_dirs:
        dir_path = Path(directory)
        if not dir_path.exists():
            continue
        try:
            for item in dir_path.iterdir():
                if not item.is_file():
                    continue
                name = item.name
                full_path = str(item.absolute())

                try:
                    age_days = (time.time() - item.stat().st_mtime) / 86400
                    if age_days > 30:
                        continue
                except Exception:
                    continue

                reasons = []
                if random_pattern.match(name):
                    reasons.append("Nombre aleatorio (común en malware droppers).")
                if name.lower().endswith((".exe", ".bat", ".ps1", ".sh", ".jar")) and " " not in name:
                    if random_pattern.match(name):
                        reasons.append("Ejecutable con nombre aleatorio en zona de descargas.")

                if reasons:
                    suspicious_files.append({
                        "path": full_path,
                        "name": name,
                        "size_bytes": item.stat().st_size,
                        "age_days": round(age_days, 1),
                        "reasons": reasons,
                        "verdict": "review",
                    })
        except PermissionError:
            continue
        except Exception:
            continue

    return suspicious_files