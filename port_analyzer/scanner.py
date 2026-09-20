"""
Scanner principal de puertos - Lee /proc/net directamente para evitar
el bug de psutil que confunde sockets de cliente con servidores.
"""

import sys
import socket
import psutil
from typing import Dict, List, Optional
from pathlib import Path

from .known_ports import KNOWN_PORTS, CATEGORY_LABELS, RISK_LABELS
from .heuristics import evaluate_port


def _get_process_info(pid):
    """Obtiene info del proceso."""
    if pid is None or pid == 0 or pid < 0:
        return {"name": "Kernel/Sistema", "path": "", "username": ""}

    try:
        proc = psutil.Process(pid)
        name = proc.name()
        try:
            path = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            path = ""
        try:
            username = proc.username()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            username = ""
        return {"name": name, "path": path, "username": username}
    except psutil.NoSuchProcess:
        return {"name": "Proceso terminado", "path": "", "username": ""}
    except psutil.AccessDenied:
        return {"name": "Oculto (Faltan permisos de SO)", "path": "", "username": ""}
    except Exception:
        return {"name": "Desconocido", "path": "", "username": ""}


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
                        "local_ip": conn.laddr.ip if conn.laddr else "0.0.0.0",
                        "local_port": conn.laddr.port if conn.laddr else 0,
                        "pid": conn.pid or 0,
                    })
                elif conn.type == socket.SOCK_DGRAM and (not conn.raddr or not conn.raddr.ip):
                    listening.append({
                        "proto": "UDP",
                        "local_ip": conn.laddr.ip if conn.laddr else "0.0.0.0",
                        "local_port": conn.laddr.port if conn.laddr else 0,
                        "pid": conn.pid or 0,
                    })
        except psutil.AccessDenied:
            return {"status": "error", "detail": "Permisos insuficientes. Ejecuta con sudo."}
        except Exception as e2:
            return {"status": "error", "detail": str(e2)}

    debug_total = len(listening)

    # Construir reporte con filtrado de apps cliente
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

        if verdict == "critical":
            alerts.append({
                "level": "critical",
                "port": port,
                "process": process_name,
                "score": score,
                "reasons": reasons,
                "summary": f"🚨 CRÍTICO: Puerto {port} ({port_info.get('desc', 'Desconocido')}) "
                           f"ejecutado por {process_name}. {reasons[0] if reasons else ''}"
            })
        elif verdict == "suspicious":
            alerts.append({
                "level": "warning",
                "port": port,
                "process": process_name,
                "score": score,
                "reasons": reasons,
                "summary": f"⚠️ REVISIÓN: Puerto {port} requiere inspección. "
                           f"Proceso: {process_name}. Score: {score}/100."
            })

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
            "verdict": verdict,
            "score": score,
            "reasons": reasons,
            "needs_review": eval_result["needs_review"],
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
            watch_dirs += ["/tmp", "/var/tmp"]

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