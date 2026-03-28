import os
import subprocess
import json
import logging
import time
from pathlib import Path
from .celery_app import celery_app
from .db import neo4j_conn
from .ai_engine import lucy_engine
from .workspace import workspace_path
from .session import save_session

import redis
from datetime import datetime

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

# Redis client for broadcasting logs to WebSockets
redis_client = redis.Redis(host='redis', port=6379, db=0, decode_responses=True)

# ── Plugin registry — full class names prevent ambiguity in Volatility 3 ──────
PLUGIN_SETS = {
    "windows": {
        "triage":  ["windows.pslist.PsList", "windows.pstree.PsTree", "windows.cmdline.CmdLine"],
        "network": ["windows.netscan.NetScan"],
        "stealth": [
            "windows.malfind.Malfind",
            "windows.svcscan.SvcScan",
            "windows.modules.Modules",
            "windows.dlllist.DllList",
            "windows.ssdt.SSDT",
        ],
    },
    "linux": {
        "triage":  ["linux.pslist.PsList", "linux.pstree.PsTree"],
        "network": ["linux.netstat.NetStat"],
        "stealth": [
            "linux.malfind.Malfind",
            "linux.lsmod.Lsmod",
            "linux.check_syscall.Check_syscall",
            "linux.proc_maps.ProcMaps",
        ],
    },
    "mac": {
        "triage":  ["mac.pslist.PsList", "mac.pstree.PsTree"],
        "network": ["mac.netstat.NetStat"],
        "stealth": [
            "mac.malfind.Malfind",
            "mac.lsmod.Lsmod",
            "mac.check_syscall.Check_syscall",
        ],
    },
}

# Canonical pslist / pstree / malfind / netscan keys per OS
PSLIST_KEY  = {"windows": "windows.pslist.PsList",  "linux": "linux.pslist.PsList",  "mac": "mac.pslist.PsList"}
PSTREE_KEY  = {"windows": "windows.pstree.PsTree",  "linux": "linux.pstree.PsTree",  "mac": "mac.pstree.PsTree"}
MALFIND_KEY = {"windows": "windows.malfind.Malfind","linux": "linux.malfind.Malfind", "mac": "mac.malfind.Malfind"}
NETSCAN_KEY = {"windows": "windows.netscan.NetScan", "linux": "linux.netstat.NetStat","mac": "mac.netstat.NetStat"}


def broadcast_log(message: str, level: str = "INFO"):
    """Publishes a log message to the Redis channel for WebSocket broadcasting."""
    log_data = {"timestamp": datetime.now().isoformat(), "level": level, "message": message}
    try:
        redis_client.publish("memhunt_logs", json.dumps(log_data))
    except Exception as e:
        logger.error(f"Failed to broadcast log: {e}")


# ── Unified field extractors — normalise Windows / Linux / macOS column names ──

def _pid(row):
    return row.get("PID") or row.get("Pid") or row.get("pid")

def _ppid(row):
    return row.get("PPID") or row.get("PPid") or row.get("ppid") or 0

def _name(row):
    return (row.get("ImageFileName") or row.get("COMM") or
            row.get("comm") or row.get("name") or "Unknown")

def _threads(row):
    return row.get("Threads") or row.get("threads") or 0

def _handles(row):
    return row.get("Handles") or row.get("handles") or 0

def _cmdline(row):
    return row.get("CommandLine") or row.get("cmdline") or row.get("Args") or ""

def _remote_addr(row):
    return (row.get("ForeignAddr") or row.get("RemoteAddr") or
            row.get("foreign_addr") or row.get("remote_addr") or "0.0.0.0")

def _remote_port(row):
    return (row.get("ForeignPort") or row.get("RemotePort") or
            row.get("foreign_port") or row.get("remote_port") or 0)

def _local_addr(row):
    return row.get("LocalAddr") or row.get("local_addr") or "0.0.0.0"

def _local_port(row):
    return row.get("LocalPort") or row.get("local_port") or 0

def _proto(row):
    return row.get("Proto") or row.get("proto") or row.get("Protocol") or "TCP"


def _run_vol_plugin(dump_file_path: str, plugin: str) -> list:
    """Run a Volatility 3 plugin and return parsed JSON rows. Never raises."""
    broadcast_log(f"Executing Volatility 3: {plugin}")
    try:
        cmd = ["vol", "-f", dump_file_path, "-s", "/app/symbols", "-r", "json", plugin]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            stderr_snippet = res.stderr[:300] if res.stderr else "(no stderr)"
            if "symbol_table_name" in res.stderr or "layer_name" in res.stderr:
                broadcast_log(
                    f"[SYMBOLS MISSING] {plugin} needs ISF for this kernel. "
                    "Place ISF JSON in ./symbols/ — see docs/symbols.md",
                    level="WARNING"
                )
            else:
                logger.error(f"Volatility failure [{plugin}]: {stderr_snippet}")
            return []
        json_start = res.stdout.find("[")
        if json_start != -1:
            rows = json.loads(res.stdout[json_start:])
            broadcast_log(f"{plugin} → {len(rows)} rows")
            return rows
        return []
    except subprocess.TimeoutExpired:
        broadcast_log(f"[TIMEOUT] {plugin} exceeded 5 min — skipped", level="WARNING")
        return []
    except Exception as e:
        logger.error(f"Error executing {plugin}: {e}")
        return []


def _detect_os(dump_file_path: str) -> str:
    """Four-pass OS fingerprint: extension → windows.info → mac check → banners fallback."""
    broadcast_log("Probing memory image for OS fingerprint...")

    # Pass 0: Extension heuristics
    ext = Path(dump_file_path).suffix.lower()
    if ext == ".lime":
        broadcast_log("OS fingerprint: LINUX (LiME format)")
        return "linux"

    # Pass 1: Windows — check for NtMajorVersion in JSON output
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "windows.info.Info"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode == 0 and "NtMajorVersion" in res.stdout:
            broadcast_log("OS fingerprint: WINDOWS (windows.info.Info)")
            return "windows"
    except Exception as e:
        logger.error(f"windows.info probe failed: {e}")

    # Pass 2: macOS — check for Mach-O magic or Darwin banner
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "banners.Banners"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        out = res.stdout.lower()
        if "darwin" in out or "xnu" in out:
            broadcast_log("OS fingerprint: MACOS (Darwin/XNU banner)")
            return "mac"
        if "linux" in out:
            broadcast_log("OS fingerprint: LINUX (banners.Banners)")
            return "linux"
    except Exception as e:
        logger.error(f"banners.Banners probe failed: {e}")

    broadcast_log("OS fingerprint: defaulting to WINDOWS")
    return "windows"


def _extract_rootkit_indicators(telemetry: dict, detected_os: str) -> dict:
    """Extract rootkit/hook indicators from stealth plugin output."""
    indicators = {"ssdt_hooks": 0, "syscall_hooks": 0, "hidden_modules": [], "suspicious_services": []}

    # Windows SSDT hooks
    ssdt_rows = telemetry.get("windows.ssdt.SSDT", [])
    hooked = [r for r in ssdt_rows if r.get("Module") and "win32k" not in str(r.get("Module", "")).lower()
              and "ntoskrnl" not in str(r.get("Module", "")).lower()]
    indicators["ssdt_hooks"] = len(hooked)
    if hooked:
        broadcast_log(f"ROOTKIT ALERT: {len(hooked)} anomalous SSDT entries detected", level="WARNING")

    # Linux syscall hooks
    syscall_rows = telemetry.get("linux.check_syscall.Check_syscall", [])
    hooked_sc = [r for r in syscall_rows if r.get("HandlerSymbol") == "UNKNOWN"]
    indicators["syscall_hooks"] = len(hooked_sc)
    if hooked_sc:
        broadcast_log(f"ROOTKIT ALERT: {len(hooked_sc)} hooked syscall entries detected", level="WARNING")

    # macOS syscall hooks
    mac_sc = telemetry.get("mac.check_syscall.Check_syscall", [])
    hooked_mac = [r for r in mac_sc if r.get("HandlerSymbol") == "UNKNOWN"]
    indicators["syscall_hooks"] += len(hooked_mac)

    # Suspicious Windows services (non-standard paths)
    svc_rows = telemetry.get("windows.svcscan.SvcScan", [])
    for svc in svc_rows:
        binary = str(svc.get("Binary", "")).lower()
        if binary and not any(p in binary for p in ["system32", "syswow64", "windows\\", ""]):
            indicators["suspicious_services"].append(svc.get("Name", "unknown"))
    if indicators["suspicious_services"]:
        broadcast_log(f"SUSPICIOUS SERVICES: {', '.join(indicators['suspicious_services'][:5])}", level="WARNING")

    return indicators


@celery_app.task(bind=True)
def process_memory_dump(self, dump_path: str, settings: dict = None):
    """Unified forensic pipeline — Windows / Linux / macOS."""
    dump_path = str(dump_path)
    dump_id = os.path.basename(dump_path)
    broadcast_log(f"Forensic Extraction Started: {dump_id}")

    settings = settings or {"triage": True, "network": True, "stealth": True}
    carve_dir = workspace_path("dumps") / "carves" / dump_id
    carve_dir.mkdir(parents=True, exist_ok=True)

    # ── Phase 1: OS Recognition ───────────────────────────────────────────────
    detected_os = _detect_os(dump_path)
    broadcast_log(f"Target Identity: {detected_os.upper()} platform confirmed.")
    os_plugins = PLUGIN_SETS.get(detected_os, PLUGIN_SETS["windows"])

    # ── Phase 2: Topology Extraction ─────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Running Volatility', 'progress': 10})
    plugins = []
    if settings.get("triage"):
        plugins.extend(os_plugins["triage"])
    if settings.get("network"):
        plugins.extend(os_plugins["network"])
    if settings.get("stealth"):
        plugins.extend(os_plugins["stealth"])
    if settings.get("custom_plugin"):
        plugins.append(settings["custom_plugin"])
        broadcast_log(f"Custom plugin queued: {settings['custom_plugin']}")

    telemetry = {}
    for i, plugin in enumerate(plugins):
        progress = 10 + int(i * 40 / max(len(plugins), 1))
        self.update_state(state='PROGRESS', meta={'step': f'Analyzing {plugin}', 'progress': progress})
        telemetry[plugin] = _run_vol_plugin(dump_path, plugin)

    # ── Phase 2b: Rootkit / Hook Analysis ────────────────────────────────────
    rootkit = _extract_rootkit_indicators(telemetry, detected_os)

    # Build parent map from pstree, fallback to pslist PPID
    parent_map = {}
    for row in telemetry.get(PSTREE_KEY[detected_os], []):
        pid = _pid(row)
        ppid = _ppid(row)
        if pid and ppid:
            parent_map[pid] = ppid

    # ── Phase 3: Binary Carving ───────────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Carving Segments', 'progress': 50})
    mkey = MALFIND_KEY[detected_os]
    if telemetry.get(mkey):
        broadcast_log(f"Carving {len(telemetry[mkey])} injected memory segments...")
        cmd = ["vol", "-f", dump_path, "-s", "/app/symbols",
               "-o", str(carve_dir), "-r", "json", mkey, "--dump"]
        try:
            subprocess.run(cmd, capture_output=True, timeout=180)
        except Exception as e:
            logger.error(f"Carving failed: {e}")

    # ── Phase 4: Scoring & Adaptive Enrichment ────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Enriching Suspicious Nodes', 'progress': 60})

    pslist_rows   = telemetry.get(PSLIST_KEY[detected_os], [])
    nkey          = NETSCAN_KEY[detected_os]
    malfind_pids  = {_pid(p) for p in telemetry.get(mkey, []) if _pid(p)}
    network_pids  = {_pid(p) for p in telemetry.get(nkey, []) if _pid(p)}
    carved_files  = list(carve_dir.glob("*.dmp"))
    binary_insights = {}
    process_scores  = []

    # DLL map: pid → list of dll paths (Windows only)
    dll_map: dict = {}
    for row in telemetry.get("windows.dlllist.DllList", []):
        p = _pid(row)
        if p:
            dll_map.setdefault(p, []).append(row.get("FullDllPath") or row.get("Base") or "")

    # cmdline map: pid → cmdline string
    cmdline_map: dict = {}
    for row in telemetry.get("windows.cmdline.CmdLine", []):
        p = _pid(row)
        if p:
            cmdline_map[p] = _cmdline(row)

    for proc in pslist_rows:
        pid = _pid(proc)
        if not pid:
            continue

        ppid        = parent_map.get(pid, _ppid(proc))
        name        = _name(proc)
        parent_proc = next((p for p in pslist_rows if _pid(p) == ppid), {})
        parent_name = _name(parent_proc)

        # Proc maps RWX count for Linux (supplement malfind)
        proc_map_rwx = 0
        if detected_os in ("linux", "mac"):
            proc_map_rwx = len([
                r for r in telemetry.get("linux.proc_maps.ProcMaps", [])
                if _pid(r) == pid and "rwx" in str(r.get("Perms", r.get("prot", ""))).lower()
            ])

        rwx_count = len([p for p in telemetry.get(mkey, []) if _pid(p) == pid]) + proc_map_rwx
        suspicious_dlls = [d for d in dll_map.get(pid, [])
                           if d and not any(p in d.lower() for p in ["system32", "syswow64", "windows\\"])]

        features = {
            "name": name,
            "parent_name": parent_name,
            "threads": _threads(proc),
            "handles": _handles(proc),
            "rwx_segments": rwx_count,
            "has_network": pid in network_pids,
            "has_injection": pid in malfind_pids or any(str(pid) in f.name for f in carved_files),
            "capa_count": len(suspicious_dlls),  # initial proxy; updated after capa
            "parent_suspicious": parent_name in (
                "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "regsvr32.exe", "rundll32.exe", "bash", "sh", "python3"
            ),
        }

        # Boost score for rootkit indicators on this PID
        if rootkit["ssdt_hooks"] > 0 or rootkit["syscall_hooks"] > 0:
            features["has_injection"] = True

        verdict_data = lucy_engine.score_process(features)

        # Adaptive deep-dive for suspicious processes
        if verdict_data["score"] > 0.4 or features["has_injection"]:
            carve_file = next((f for f in carved_files if str(pid) in f.name), None)
            if carve_file:
                broadcast_log(f"Deep Analysis: {name} (PID {pid}) — running capa + floss...")
                insights = {"capa": [], "floss": []}
                try:
                    cres = subprocess.run(
                        ["capa", "--json", str(carve_file)],
                        capture_output=True, text=True, timeout=120
                    )
                    if cres.returncode == 0:
                        data = json.loads(cres.stdout)
                        for rule in data.get("rules", {}).values():
                            attck = rule.get("meta", {}).get("att&ck", [])
                            if attck:
                                insights["capa"].extend(
                                    [f"{a['id']} - {a['capability']}" for a in attck]
                                )
                except Exception as e:
                    logger.error(f"capa failed for PID {pid}: {e}")
                try:
                    fres = subprocess.run(
                        ["floss", str(carve_file), "--no-static-strings"],
                        capture_output=True, text=True, timeout=120
                    )
                    if fres.returncode == 0:
                        insights["floss"] = [
                            l.strip() for l in fres.stdout.split("\n")
                            if len(l.strip()) > 8
                        ][:15]
                except Exception as e:
                    logger.error(f"floss failed for PID {pid}: {e}")

                features["capa_count"] = len(insights["capa"])
                verdict_data = lucy_engine.score_process(features)
                binary_insights[pid] = insights

        process_scores.append(verdict_data["score"])

        # ── Phase 5: Neo4j Sync ───────────────────────────────────────────────
        broadcast_log(f"Syncing PID {pid} ({name}) → Neo4j")
        metadata = {
            "SID":         str(proc.get("SessionId", proc.get("session_id", "0"))),
            "CommandLine": cmdline_map.get(pid, _cmdline(proc)),
            "Score":       verdict_data["score"],
            "Verdict":     verdict_data["verdict"],
            "Reasoning":   verdict_data["reasoning"],
            "FLOSS":       binary_insights.get(pid, {}).get("floss", []),
            "CAPA":        binary_insights.get(pid, {}).get("capa", []),
            "Malicious":   verdict_data["verdict"] == "MALICIOUS",
            "RWX":         rwx_count,
            "OS":          detected_os,
            "SuspiciousDLLs": suspicious_dlls[:5],
            "RootkitHooks": rootkit["ssdt_hooks"] + rootkit["syscall_hooks"],
        }
        neo4j_conn.insert_process(dump_id, pid, ppid, name, metadata)

    # ── Sync Network Connections ──────────────────────────────────────────────
    for conn in telemetry.get(nkey, []):
        pid = _pid(conn)
        if not pid:
            continue
        try:
            neo4j_conn.insert_network_connection(
                dump_id, pid,
                _local_addr(conn), _local_port(conn),
                _remote_addr(conn), _remote_port(conn),
                _proto(conn),
            )
        except Exception as e:
            logger.error(f"Neo4j network insert failed: {e}")

    # ── Final Verdict ─────────────────────────────────────────────────────────
    max_score    = max(process_scores) if process_scores else 0.0
    risk_pct     = round(max_score * 100, 1)
    verdict_label = "MALICIOUS" if max_score > 0.75 else "SUSPICIOUS" if max_score > 0.4 else "CLEAN"

    broadcast_log(f"Analysis complete: {len(process_scores)} processes | "
                  f"Verdict: {verdict_label} ({risk_pct}%)")
    if rootkit["ssdt_hooks"] or rootkit["syscall_hooks"]:
        broadcast_log(
            f"ROOTKIT INDICATORS: {rootkit['ssdt_hooks']} SSDT hooks, "
            f"{rootkit['syscall_hooks']} syscall hooks", level="WARNING"
        )

    self.update_state(state='SUCCESS', meta={'progress': 100})
    return {
        "status":      "SUCCESS",
        "dump_id":     dump_id,
        "detected_os": detected_os,
        "ai_verdict":  {"risk_score": risk_pct, "classification": verdict_label},
    }
