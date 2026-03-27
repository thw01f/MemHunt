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
        # Volatility CRITICAL: always use "-r json" flag
        cmd = ["vol", "-f", dump_file_path, "-r", "json", plugin]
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
    """Fingerprint target OS banner."""
    broadcast_log("Probing memory image for OS fingerprint...")
    try:
        cmd = ["vol", "-f", dump_file_path, "banners.Banners"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        output_lower = res.stdout.lower()
        if "linux" in output_lower: return "linux"
        return "windows"
    except Exception as e:
        logger.error(f"Detection failed: {e}")
        return "windows"

@celery_app.task(bind=True)
def process_memory_dump(self, dump_path: str, settings: dict = None):
    """
    Unified forensic pipeline task.
    """
    dump_path = str(dump_path)
    dump_basename = os.path.basename(dump_path)
    # Strip extension so "1774602162_imagery.raw" → "1774602162_imagery"
    dump_id = os.path.splitext(dump_basename)[0]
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

    telemetry = {}
    for i, plugin in enumerate(plugins):
        progress = 10 + (i * (40 // len(plugins)))
        self.update_state(state='PROGRESS', meta={'step': f'Analyzing {plugin}', 'progress': progress})
        telemetry[plugin] = _run_vol_plugin(dump_path, plugin)

    # ── Phase 3: Binary Carving ───────────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Carving Segments', 'progress': 50})
    malfind_key = f"{detected_os}.malfind"
    if telemetry.get(malfind_key):
        broadcast_log(f"Carving {len(telemetry[malfind_key])} injected memory segments...")
        cmd = ["vol", "-f", dump_path, "-o", str(carve_dir), "-r", "json", malfind_key, "--dump"]
        subprocess.run(cmd, capture_output=True, timeout=180)

    # ── Phase 4: Binary Enrichment ────────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Enriching Carves', 'progress': 60})
    binary_insights = {}
    carved_files = list(carve_dir.glob("*.dmp"))
    if carved_files:
        broadcast_log(f"Performing deep enrichment on {len(carved_files)} binaries...")
        for binary in carved_files:
            insights = {"capa": [], "floss": []}
            # Capa
            cres = subprocess.run(["capa", "-j", str(binary)], capture_output=True, text=True, timeout=120)
            if cres.returncode == 0:
                try:
                    data = json.loads(cres.stdout)
                    for rule in data.get("rules", {}).values():
                        attck = rule.get("meta", {}).get("att&ck", [])
                        if attck: insights["capa"].extend([f"{a['id']} - {a['capability']}" for a in attck])
                except: pass
            # FLOSS
            fres = subprocess.run(["floss", str(binary), "--no-static-strings"], capture_output=True, text=True, timeout=120)
            if fres.returncode == 0:
                insights["floss"] = [l.strip() for l in fres.stdout.split("\n") if len(l.strip()) > 8][:10]
            binary_insights[binary.name] = insights

    # ── Phase 5: Neo4j Sync & Scoring ─────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Syncing Graph', 'progress': 80})
    broadcast_log("Synchronizing execution nodes with Neo4j Graph DB...")
    
    pslist_key = f"{detected_os}.pslist"
    netscan_key = f"{detected_os}.netscan" if detected_os == "windows" else "linux.netstat"
    malfind_pids = {p.get("PID") for p in telemetry.get(malfind_key, []) if p.get("PID")}
    network_pids = {p.get("PID") for p in telemetry.get(netscan_key, []) if p.get("PID")}
    
    all_scores = []
    for proc in telemetry.get(pslist_key, []):
        pid = proc.get("PID")
        if not pid: continue
        
        # Heuristic insights
        has_carve = any(str(pid) in f.name for f in carved_files)
        insights = binary_insights.get(next((f.name for f in carved_files if str(pid) in f.name), ""), {"capa": [], "floss": []})
        
        features = {
            "threads": proc.get("Threads", 0),
            "handles": proc.get("Handles", 0),
            "rwx_segments": len([p for p in telemetry.get(malfind_key, []) if p.get("PID") == pid]),
            "has_network": pid in network_pids,
            "has_injection": pid in malfind_pids or has_carve,
            "ppid": proc.get("PPID", 0),
            "name": proc.get("ImageFileName", proc.get("COMM", "Unknown")),
        }
        
        score = lucy_engine.score_process(features)
        all_scores.append(score)
        
        metadata = {
            "SID": str(proc.get("SessionId", "0")),
            "CommandLine": proc.get("CommandLine", ""),
            "SHAP": float(f"{score * 100:.1f}"),
            "FLOSS": insights["floss"],
            "CAPA": insights["capa"],
            "Malicious": score > 0.75
        }
        neo4j_conn.insert_process(dump_id, pid, proc.get("PPID", 0), features["name"], metadata)

    for conn in telemetry.get(netscan_key, []):
        neo4j_conn.insert_network_connection(
            dump_id, conn.get("PID"),
            conn.get("LocalAddr", "0.0.0.0"), conn.get("LocalPort", 0),
            conn.get("ForeignAddr", "0.0.0.0"), conn.get("ForeignPort", 0),
            conn.get("Proto", "TCP")
        )

    max_risk = max(all_scores) if all_scores else 0
    save_session(str(self.request.id), dump_id, "COMPLETED", {"risk_score": max_risk * 100})
    broadcast_log(f"Cyber-Deck Enrichment Complete: {max_risk*100:.1f}% risk detected.")
    
    self.update_state(state='SUCCESS', meta={'progress': 100})
    return {"status": "SUCCESS", "dump_id": dump_id}
