"""
Heurísticas de revisión profunda.
Evalúa si un puerto/proceso es legítimo más allá de "está en la lista".
"""

import sys
from typing import Dict, List

WINDOWS_SYSTEM_PROCS = {
    "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
    "explorer.exe", "taskhost.exe", "taskhostw.exe", "smss.exe", "wininit.exe",
    "rundll32.exe", "dllhost.exe", "conhost.exe", "audiodg.exe", "spoolsv.exe",
    "System", "Registry"
}

LINUX_SYSTEM_PROCS = {
    "systemd", "init", "kthreadd", "kworker", "ksoftirqd", "migration",
    "sshd", "cron", "rsyslogd", "networkd", "resolved", "polkitd",
    "dbus-daemon", "NetworkManager"
}

TRUSTED_APP_NAMES = {
    "chrome.exe", "firefox.exe", "msedge.exe", "brave.exe", "opera.exe",
    "code.exe", "pycharm", "pycharm64.exe", "intellij", "webstorm",
    "telegram.exe", "discord.exe", "slack.exe", "teams.exe", "zoom.exe",
    "whatsapp.exe", "skype.exe",
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
    "notion.exe", "obsidian.exe", "figma.exe",
    "spotify.exe",
    "docker", "dockerd", "containerd", "com.docker.backend",
    "node", "node.exe", "python", "python.exe", "python3", "java",
}


def evaluate_port(port: int, port_info: Dict, process_name: str, proc_path: str = "") -> Dict:
    reasons: List[str] = []
    score = 0
    verdict = "legit"
    is_windows = sys.platform.startswith("win")

    # 1. Puerto peligroso en BD
    if port_info.get("risk") == "danger":
        score += 70
        verdict = "critical"
        reasons.append("Puerto clasificado como crítico en la base de datos de amenazas.")

    # 2. Categoría peligrosa
    if port_info.get("cat") in ("suspicious", "p2p"):
        if verdict != "critical":
            verdict = "critical"
        score += 50
        reasons.append(f"Categoría de riesgo: {port_info.get('cat')} (asociado históricamente a malware o abuso).")

    # 3. Puerto desconocido
    if not port_info:
        score += 30
        if verdict == "legit":
            verdict = "suspicious"
        reasons.append(f"Puerto {port} no aparece en la base de datos de servicios conocidos.")

    # 4. Puerto alto sin proceso
    if (not process_name or process_name in ("", "Desconocido", "Oculto (Faltan permisos de SO)", "Desconocido/Privilegiado")):
        if port > 1024:
            score += 25
            if verdict == "legit":
                verdict = "suspicious"
            reasons.append("Puerto alto (>1024) sin proceso identificable. Posible servicio oculto.")

    # 5. Proceso Windows fuera de System32
    if is_windows and process_name and proc_path:
        proc_lower = process_name.lower()
        path_lower = proc_path.lower().replace("\\", "/")
        if proc_lower in WINDOWS_SYSTEM_PROCS:
            if "/windows/system32" not in path_lower and "/windows/syswow64" not in path_lower:
                score += 60
                verdict = "critical"
                reasons.append(f"⚠️ {process_name} debería estar en System32, pero está en: {proc_path}. Posible DLL hijacking o rootkit.")

    # 6. Proceso Linux fuera de /usr|/bin|/sbin
    if not is_windows and process_name and proc_path:
        proc_lower = process_name.lower()
        path_lower = proc_path.lower()
        if proc_lower in {"sshd", "systemd", "cron", "rsyslogd"}:
            if "/usr/" not in path_lower and "/bin/" not in path_lower and "/sbin/" not in path_lower:
                score += 60
                verdict = "critical"
                reasons.append(f"⚠️ {process_name} está fuera de /usr o /bin: {proc_path}. Posible rootkit.")

    # 7. Proceso desde carpeta temporal
    if proc_path:
        p = proc_path.lower().replace("\\", "/")
        bad_paths = ["/tmp/", "c:/users/", "c:/temp", "c:/windows/temp", "appdata/local/temp", "downloads/"]  # nosec B108
        if is_windows and process_name:
            proc_lower_name = process_name.lower()
            if proc_lower_name not in TRUSTED_APP_NAMES:
                if any(b in p for b in bad_paths):
                    score += 35
                    if verdict == "legit":
                        verdict = "suspicious"
                    reasons.append(f"Proceso ejecutándose desde ubicación temporal: {proc_path}")

    # 8. Puerto alto + proceso no reconocido
    if port >= 49152 and process_name and process_name.lower() not in TRUSTED_APP_NAMES:
        if not port_info:
            score += 10

    # 9. Servicios marcados para revisión
    if port_info.get("risk") == "review":
        score += 10
        if verdict == "legit":
            verdict = "suspicious" if score >= 25 else "legit"
        reasons.append("Servicio marcado para revisión manual — verifica que deba estar expuesto.")

    score = min(score, 100)

    return {
        "verdict": verdict,
        "score": score,
        "reasons": reasons if reasons else ["Sin anomalías detectadas en la heurística."],
        "needs_review": verdict in ("suspicious", "critical"),
    }


def get_known_ports_for_os(os_type: str = "both") -> List[int]:
    return [p for p, info in KNOWN_PORTS.items() if info["os"] in ("both", os_type)]