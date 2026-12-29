"""
SIEM-Ready Centralized Logging Module (ECS/JSONL format).

Emits one JSON object per line to logs/security_events.jsonl.
Ensures automatic creation of logs/ directory with adequate permissions.
All logging is best-effort: failures are caught so they never crash request handling.
"""

import json
import os
import time
import pwd
from datetime import datetime, timezone
from pathlib import Path
import logging

# Module-level logger for fallback
_logger = logging.getLogger("fortihash.security_events")

# --- Configuration ---
BASE_DIR = Path(__file__).resolve().parent.parent  # /home/thiago/FortiHash
LOG_DIR = BASE_DIR / "logs"
JSONL_PATH = LOG_DIR / "security_events.jsonl"

# Ensure logs/ directory exists at import time
try:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    # Set restrictive permissions: owner-only access (rwx), no group/other
    os.chmod(str(LOG_DIR), 0o700)
except OSError:
    pass


def _ensure_jsonl_open():
    """Ensure the JSONL file exists and is writable; create if missing."""
    try:
        if not JSONL_PATH.exists():
            JSONL_PATH.touch(mode=0o640, exist_ok=True)
            os.chmod(str(JSONL_PATH), 0o640)
    except OSError:
        pass


def _format_timestamp():
    """Return ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _get_source_ip(request):
    """Extract source IP from FastAPI request or return 'unknown'."""
    try:
        return getattr(request, "client", None).host if request else "unknown"
    except Exception:
        return "unknown"


def _get_process_info_from_pid(pid):
    """Extract process metadata from /proc/<pid>/ for inclusion in events."""
    try:
        import os as _os
        exe_path = ""
        exe_link = f"/proc/{pid}/exe"
        if _os.path.exists(exe_link):
            try:
                exe_path = _os.readlink(exe_link)
            except Exception:
                pass
        cmdline = ""
        cmdline_path = f"/proc/{pid}/cmdline"
        if _os.path.exists(cmdline_path):
            try:
                with open(cmdline_path, "r", errors="replace") as f:
                    cmdline = f.read().replace("\0", " ").strip()
            except Exception:
                pass
        sha256 = ""
        if exe_path and _os.path.isfile(exe_path):
            try:
                sha256 = _file_sha256(exe_path)
            except Exception:
                pass
        username = ""
        try:
            with open(f"/proc/{pid}/status", "r", errors="replace") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        uid_part = line.split()[1]
                        try:
                            username = pwd.getpwuid(int(uid_part)).pw_name
                        except Exception:
                            username = f"uid-{uid_part}"
                        break
        except Exception:
            pass
        return {"executable": exe_path, "cmdline": cmdline, "sha256": sha256, "username": username}
    except Exception:
        return {"executable": "", "cmdline": "", "sha256": "", "username": ""}


def _file_sha256(filepath):
    """Calculate SHA-256 hash of a file (8192-byte chunks)."""
    try:
        import hashlib as _hashlib
        sha256 = _hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return ""


def _get_algorithm_for_hash(hash_str):
    """Return algorithm name based on hash length."""
    h = hash_str.strip().lower().replace(" ", "").replace("\n", "")
    L = len(h)
    if L == 32:
        return "md5"
    elif L == 40:
        return "sha1"
    elif L == 64:
        return "sha256"
    elif L == 96:
        return "sha384"
    elif L == 128:
        return "sha512"
    return "sha256"


def log_event(event_category, event_action, event_outcome, severity,
              source_ip=None, process_pid=None, process_executable=None,
              process_hash_sha256=None, mitre_technique_id=None,
              message="", request=None):
    """
    Emit a single structured log event to the JSONL file.

    Parameters use None to mean "not available" — the resulting JSON line
    will contain the field set to null rather than omitted.
    """
    try:
        _ensure_jsonl_open()

        # Build ECS-style JSON object
        event = {
            "@timestamp": _format_timestamp(),
            "event.category": event_category,
            "event.action": event_action,
            "event.outcome": event_outcome,
            "severity": severity,
            "source.ip": source_ip or "unknown",
            "process.pid": process_pid if process_pid is not None else "",
            "process.executable": process_executable or "",
            "process.hash.sha256": process_hash_sha256 or "",
            "mitre.technique_id": mitre_technique_id or "",
            "message": message or "",
        }

        line = json.dumps(event, ensure_ascii=False)
        with open(str(JSONL_PATH), "a", encoding="utf-8") as f:
            f.write(line + "\n")
        f.flush()
        # Ensure file persists
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    except Exception:
        # Best-effort: never crash the calling code
        pass


def log_login_failure(request, detail, success=False):
    """Log login failure (rate-limit block or wrong password)."""
    severity = "CRITICAL" if not success else "MEDIUM"
    log_event(
        event_category="authentication",
        event_action="login_failure",
        event_outcome="failed" if not success else "succeeded",
        severity=severity,
        source_ip=_get_source_ip(request),
        process_pid=getattr(request, "state", None).get("pid", "") if request else "",
        message=f"Login failure: {detail}",
        request=request,
    )


def log_rate_limit_block(request, remaining=None, reset=None):
    """Log rate-limit (429) block event."""
    reset_str = f", resets in {reset}s" if reset else ""
    detail = f"Rate limit exceeded{reset_str}"
    if remaining is not None:
        detail += f", remaining={remaining}"
    log_event(
        event_category="authentication",
        event_action="rate_limit_block",
        event_outcome="blocked",
        severity="HIGH",
        source_ip=_get_source_ip(request),
        message=detail,
        request=request,
    )


def log_liveness_failure(request, reasons, enrollment=False):
    """Log biometric liveness failure."""
    action = "enrollment_liveness_fail" if enrollment else "login_liveness_fail"
    log_event(
        event_category="biometric",
        event_action=action,
        event_outcome="failed",
        severity="HIGH",
        source_ip=_get_source_ip(request),
        message=f"Liveness detection failed: {reasons}",
        request=request,
    )


def log_hibp_breach_check(request, password_hash, breach_count, threshold_reached=False):
    """Log HIBP password breach check."""
    severity = "CRITICAL" if breach_count > 0 and threshold_reached else "MEDIUM"
    log_event(
        event_category="password",
        event_action="hibp_check",
        event_outcome="breach_detected" if breach_count > 0 else "checked",
        severity=severity,
        source_ip=_get_source_ip(request),
        message=f"HIBP check: {breach_count} breach(s) found" if breach_count > 0 else "HIBP check completed",
        request=request,
    )


def log_port_alert(request, port, process_name, pid, sha256, username,
                   mitre_techniques, severity, reasons, summary):
    """Log suspicious port/process alert from Mini-EDR."""
    log_event(
        event_category="process",
        event_action="suspicious_port",
        event_outcome="detected",
        severity=severity,
        source_ip=_get_source_ip(request),
        process_pid=pid,
        process_executable=process_name,
        process_hash_sha256=sha256,
        mitre_technique_id=",".join(mitre_techniques) if mitre_techniques else "",
        message=summary,
        request=request,
    )


def log_fim_change(request, path, change_type, old_state=None, new_state=None):
    """Log File Integrity Monitoring change event."""
    log_event(
        event_category="file_integrity",
        event_action=f"fim_{change_type.lower()}",
        event_outcome=change_type,
        severity="HIGH" if change_type in ("MODIFIED", "PERMISSIONS_CHANGED") else "CRITICAL",
        source_ip=_get_source_ip(request),
        message=f"FIM {change_type}: {path}",
        request=request,
    )


def _generate_simple_hash(data_source):
    """Generate a simple hash for file paths / states when full hash not available."""
    import hashlib
    try:
        return hashlib.sha256(str(data_source).encode()).hexdigest()
    except Exception:
        return ""


# Convenience wrappers for common patterns

def log_authentication_event(request, action, outcome, severity="MEDIUM",
                             message="", pid=None, **kwargs):
    """Log any authentication-related event."""
    log_event(
        event_category="authentication",
        event_action=action,
        event_outcome=outcome,
        severity=severity,
        source_ip=_get_source_ip(request),
        process_pid=pid or "",
        message=message,
        request=request,
        **kwargs,
    )


def log_process_event(request, action, outcome, severity="MEDIUM",
                      pid=None, executable=None, sha256=None,
                      mitre_technique="", message="", **kwargs):
    """Log process-related event."""
    log_event(
        event_category="process",
        event_action=action,
        event_outcome=outcome,
        severity=severity,
        source_ip=_get_source_ip(request),
        process_pid=pid or "",
        process_executable=executable or "",
        process_hash_sha256=sha256 or "",
        mitre_technique_id=mitre_technique,
        message=message,
        request=request,
        **kwargs,
    )