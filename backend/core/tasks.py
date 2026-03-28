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

def broadcast_log(message: str, level: str = "INFO"):
    """Publishes a log message to the Redis channel for WebSocket broadcasting."""
    log_data = {
        "timestamp": datetime.now().isoformat(),
        "level": level,
        "message": message
    }
    try:
        redis_client.publish("memhunt_logs", json.dumps(log_data))
    except Exception as e:
        logger.error(f"Failed to broadcast log: {e}")

def _run_vol_plugin(dump_file_path: str, plugin: str) -> list:
    """Run a Volatility 3 plugin and return parsed JSON rows."""
    broadcast_log(f"Executing Volatility 3: {plugin}")
    try:
        # Volatility CRITICAL: always use "-r json" flag; -s points to ISF symbol files
        cmd = ["vol", "-f", dump_file_path, "-s", "/app/symbols", "-r", "json", plugin]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if res.returncode != 0:
            logger.error(f"Volatility failure: {res.stderr[:500]}")
            return []
            
        json_start = res.stdout.find("[")
        if json_start != -1:
            return json.loads(res.stdout[json_start:])
        return []
    except Exception as e:
        logger.error(f"Error executing {plugin}: {e}")
        return []

def _detect_os(dump_file_path: str) -> str:
    """Three-pass OS fingerprint: extension check → windows.info.Info → banners.Banners fallback."""
    broadcast_log("Probing memory image for OS fingerprint...")
    # Pass 0: Extension-based — .lime is always Linux (LiME kernel module)
    ext = Path(dump_file_path).suffix.lower()
    if ext == ".lime":
        broadcast_log("OS fingerprint: LINUX (LiME format detected)")
        return "linux"
    # Pass 1: windows.info.Info — check for actual OS info in JSON output
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "windows.info.Info"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode == 0 and "[" in res.stdout and "NtMajorVersion" in res.stdout:
            broadcast_log("OS fingerprint: WINDOWS (via windows.info)")
            return "windows"
    except Exception as e:
        logger.error(f"windows.info probe failed: {e}")
    # Pass 2: banners.Banners — handles Linux and ambiguous images
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "banners.Banners"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if "linux" in res.stdout.lower():
            broadcast_log("OS fingerprint: LINUX (via banners.Banners)")
            return "linux"
    except Exception as e:
        logger.error(f"banners.Banners probe failed: {e}")
    broadcast_log("OS fingerprint: defaulting to WINDOWS")
    return "windows"

@celery_app.task(bind=True)
def process_memory_dump(self, dump_path: str, settings: dict = None):
    """
    Unified forensic pipeline task.
    """
    dump_path = str(dump_path)
    dump_basename = os.path.basename(dump_path)
    # Volatility dump IDs should match the safe_name precisely for UI-to-DB mapping
    dump_id = dump_basename
    broadcast_log(f"Forensic Extraction Started: {dump_id}")

    settings = settings or {"triage": True, "network": True, "stealth": True}
    # Carves live in /app/dumps/carves/<dump_id>/ — never inside the dump file
    carve_dir = workspace_path("dumps") / "carves" / dump_id
    carve_dir.mkdir(parents=True, exist_ok=True)
    
    # ── Phase 1: OS Recognition ──────────────────────────────────────────────
    detected_os = _detect_os(dump_path)
    broadcast_log(f"Target Identity: {detected_os.upper()} platform detected.")

    # ── Phase 2: Topology Extraction ─────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Running Volatility', 'progress': 10})
    plugins = []
    if settings.get("triage"):
        plugins.extend([f"{detected_os}.pslist", f"{detected_os}.pstree"])
    if settings.get("network"):
        plugins.append(f"{detected_os}.netscan" if detected_os == "windows" else "linux.netstat")
    if settings.get("stealth"):
        plugins.append(f"{detected_os}.malfind")
    if settings.get("custom_plugin"):
        plugins.append(settings["custom_plugin"])
        broadcast_log(f"Custom plugin queued: {settings['custom_plugin']}")

    telemetry = {}
    for i, plugin in enumerate(plugins):
        progress = 10 + (i * (40 // len(plugins)))
        self.update_state(state='PROGRESS', meta={'step': f'Analyzing {plugin}', 'progress': progress})
        telemetry[plugin] = _run_vol_plugin(dump_path, plugin)

    # Reconstruct true hierarchy from PSTree
    # Volatility pstree returns rows with nesting levels or explicitly linked PIDs
    parent_map = {}
    pstree_key = f"{detected_os}.pstree"
    for row in telemetry.get(pstree_key, []):
        pid = row.get("PID")
        ppid = row.get("PPID")
        if pid and ppid: parent_map[pid] = ppid

    # ── Phase 3: Binary Carving ───────────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Carving Segments', 'progress': 50})
    malfind_key = f"{detected_os}.malfind"
    if telemetry.get(malfind_key):
        broadcast_log(f"Carving {len(telemetry[malfind_key])} injected memory segments...")
        cmd = ["vol", "-f", dump_path, "-s", "/app/symbols", "-o", str(carve_dir), "-r", "json", malfind_key, "--dump"]
        subprocess.run(cmd, capture_output=True, timeout=180)

    # ── Phase 4: Initial Scoring & Adaptive Enrichment ─────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Enriching Suspicious Nodes', 'progress': 60})
    
    pslist_key = f"{detected_os}.pslist"
    netscan_key = f"{detected_os}.netscan" if detected_os == "windows" else "linux.netstat"
    malfind_pids = {p.get("PID") or p.get("Pid") for p in telemetry.get(malfind_key, []) if p.get("PID") or p.get("Pid")}
    network_pids = {p.get("PID") or p.get("Pid") for p in telemetry.get(netscan_key, []) if p.get("PID") or p.get("Pid")}
    
    binary_insights = {}
    carved_files = list(carve_dir.glob("*.dmp"))
    process_scores = []

    for proc in telemetry.get(pslist_key, []):
        pid = proc.get("PID")
        if not pid: continue
        
        ppid = parent_map.get(pid, proc.get("PPID", 0))
        name = proc.get("ImageFileName", proc.get("COMM", "Unknown"))
        
        # Get parent name for behavioral scoring
        parent_proc = next((p for p in telemetry.get(pslist_key, []) if p.get("PID") == ppid), {})
        parent_name = parent_proc.get("ImageFileName", parent_proc.get("COMM", "Unknown"))

        features = {
            "name": name,
            "parent_name": parent_name,
            "threads": proc.get("Threads", 0),
            "handles": proc.get("Handles", 0),
            "rwx_segments": len([p for p in telemetry.get(malfind_key, []) if p.get("PID") == pid]),
            "has_network": pid in network_pids,
            "has_injection": pid in malfind_pids or any(str(pid) in f.name for f in carved_files),
        }

        # 1. First pass AI score
        verdict_data = lucy_engine.score_process(features)
        
        # 2. Adaptive Enrichment: Deep dive if suspicious or malfind hit
        if verdict_data["score"] > 0.4 or features["has_injection"]:
            # Check for carved binary
            carve_file = next((f for f in carved_files if str(pid) in f.name), None)
            if carve_file:
                broadcast_log(f"Deep Analysis: Refining verdict for {name} (PID: {pid})...")
                insights = {"capa": [], "floss": []}
                # Capa analysis
                cres = subprocess.run(["capa", "--json", str(carve_file)], capture_output=True, text=True, timeout=120)
                if cres.returncode == 0:
                    try:
                        data = json.loads(cres.stdout)
                        for rule in data.get("rules", {}).values():
                            attck = rule.get("meta", {}).get("att&ck", [])
                            if attck: insights["capa"].extend([f"{a['id']} - {a['capability']}" for a in attck])
                    except: pass
                # FLOSS analysis
                fres = subprocess.run(["floss", str(carve_file), "--no-static-strings"], capture_output=True, text=True, timeout=120)
                if fres.returncode == 0:
                    insights["floss"] = [l.strip() for l in fres.stdout.split("\n") if len(l.strip()) > 8][:10]
                
                # Update features with new insights and re-score
                features["capa_count"] = len(insights["capa"])
                verdict_data = lucy_engine.score_process(features)
                binary_insights[pid] = insights

        process_scores.append(verdict_data["score"])

        # ── Phase 5: Neo4j Sync ─────────────────────────────────────────
        broadcast_log(f"Syncing analysis for PID {pid} to project: {dump_id}")
        metadata = {
            "SID": str(proc.get("SessionId", "0")),
            "CommandLine": proc.get("CommandLine", ""),
            "Score": verdict_data["score"],
            "Verdict": verdict_data["verdict"],
            "Reasoning": verdict_data["reasoning"],
            "FLOSS": binary_insights.get(pid, {}).get("floss", []),
            "CAPA": binary_insights.get(pid, {}).get("capa", []),
            "Malicious": verdict_data["verdict"] == "MALICIOUS",
            "RWX": features["rwx_segments"],
        }
        neo4j_conn.insert_process(dump_id, pid, ppid, name, metadata)

    # Sync Network Connections
    # Windows netscan uses ForeignAddr/ForeignPort; Linux netstat uses RemoteAddr/RemotePort
    for conn in telemetry.get(netscan_key, []):
        pid = conn.get("PID") or conn.get("Pid")
        if not pid:
            continue
        remote_addr = conn.get("ForeignAddr") or conn.get("RemoteAddr", "0.0.0.0")
        remote_port = conn.get("ForeignPort") or conn.get("RemotePort", 0)
        neo4j_conn.insert_network_connection(
            dump_id, pid,
            conn.get("LocalAddr", "0.0.0.0"), conn.get("LocalPort", 0),
            remote_addr, remote_port,
            conn.get("Proto", "TCP")
        )

    max_score = max(process_scores) if process_scores else 0.0
    risk_pct = round(max_score * 100, 1)
    verdict_label = "MALICIOUS" if max_score > 0.75 else "SUSPICIOUS" if max_score > 0.4 else "CLEAN"

    broadcast_log(f"Cyber-Deck Enrichment Complete for {dump_id}")
    self.update_state(state='SUCCESS', meta={'progress': 100})
    return {
        "status": "SUCCESS",
        "dump_id": dump_id,
        "detected_os": detected_os,
        "ai_verdict": {"risk_score": risk_pct, "classification": verdict_label},
    }
