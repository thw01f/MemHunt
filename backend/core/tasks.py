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

def _run_cmd(cmd):
    """Refactored subprocess runner with timeout and error handling."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            logger.error(f"Command failed: {' '.join(cmd)} - {res.stderr[:500]}")
            return None
        return res.stdout
    except Exception as e:
        logger.error(f"Subprocess Exception: {e}")
        return None

@celery_app.task(bind=True)
def process_memory_dump(self, dump_path: str, settings: dict = None):
    dump_id = os.path.basename(dump_path)
    broadcast_log(f"Starting forensic analysis on {dump_id}")
    carve_dir = workspace_path("dumps") / dump_id / "carves"
    carve_dir.mkdir(parents=True, exist_ok=True)
    
    settings = settings or {"triage": True, "network": True, "stealth": True}
    self.update_state(state='PROGRESS', meta={'step': 'Forensic Initialization', 'progress': 5})
    
    plugins = ["windows.pslist", "windows.netscan", "windows.malfind", "windows.malware.hollowprocesses"]
    telemetry = {}

    # 1. Run dispatcher.py for plugins
    for i, plugin in enumerate(plugins):
        self.update_state(state='PROGRESS', meta={'step': f'Running {plugin}', 'progress': 10 + (i * 10)})
        broadcast_log(f"Executing plugin: {plugin}")
        # Run dispatcher script as subprocess
        out = _run_cmd(["python3", "core/dispatcher.py", "-f", dump_path, "-p", plugin])
        if out:
            try:
                telemetry[plugin] = json.loads(out)
            except:
                telemetry[plugin] = []
        else:
            telemetry[plugin] = []

    # 2. Memory Carving (malfind)
    self.update_state(state='PROGRESS', meta={'step': 'Carving Malicious Segments', 'progress': 50})
    _run_cmd(["vol", "-f", dump_path, "-o", str(carve_dir), "-r", "json", "windows.malfind", "--dump"])

    # 3. Analyze Carves with Capa/FLOSS
    self.update_state(state='PROGRESS', meta={'step': 'Binary Analysis (Capa/FLOSS)', 'progress': 60})
    binary_insights = {}
    for binary in carve_dir.glob("*.dmp"):
        filename = binary.name
        insights = {"capa": [], "floss": []}
        
        # Run Capa
        capa_out = _run_cmd(["capa", "-j", str(binary)])
        if capa_out:
            try:
                data = json.loads(capa_out)
                # Extract MITRE ATT&CK tags from 'rules'
                for rule_name, rule_meta in data.get("rules", {}).items():
                    attck = rule_meta.get("meta", {}).get("att&ck", [])
                    if attck:
                        insights["capa"].extend([f"{a['id']} - {a['capability']}" for a in attck])
            except: pass
            
        # Run FLOSS
        floss_out = _run_cmd(["floss", str(binary), "--no-static-strings"])
        if floss_out:
            # Simple line parsing for interesting strings
            lines = [line.strip() for line in floss_out.split("\n") if len(line.strip()) > 8]
            insights["floss"] = lines[:20] # Cap to first 20 strings
            
        binary_insights[filename] = insights

    # 4. Threat Scoring & Ingestion
    self.update_state(state='PROGRESS', meta={'step': 'Neo4j Ingestion & Scoring', 'progress': 80})
    
    # Pre-calculating maps for performance
    malfind_pids = {p.get("PID") for p in telemetry.get("windows.malfind", []) if p.get("PID")}
    network_pids = {p.get("PID") for p in telemetry.get("windows.netscan", []) if p.get("PID")}
    
    # Map PID to rwx count
    rwx_map = {}
    for mf in telemetry.get("windows.malfind", []):
        mpid = mf.get("PID")
        if mpid:
            rwx_map[mpid] = rwx_map.get(mpid, 0) + 1

    # Simple PID -> binary mapping (crude approximation for heuristic)
    def find_insights(pid):
        for fname, ins in binary_insights.items():
            if str(pid) in fname: return ins
        return {"capa": [], "floss": []}

    all_scores = []
    for proc in telemetry.get("windows.pslist", []):
        pid = proc.get("PID")
        if not pid: continue
        
        # Binary insights (for strings/capa)
        insights = find_insights(pid)
        
        # Features for AI Engine: [threads, handles, rwx_segments, has_network, has_injection]
        features = {
            "threads": proc.get("Threads", 0),
            "handles": proc.get("Handles", 0),
            "rwx_segments": rwx_map.get(pid, 0),
            "has_network": pid in network_pids,
            "has_injection": pid in malfind_pids,
            "ppid": proc.get("PPID", 0),
            "name": proc.get("ImageFileName", "Unknown"),
        }
        
        # Calculate ensemble score (0.0 - 1.0)
        risk_float = lucy_engine.score_process(features)
        all_scores.append(risk_float)
        
        # Scale for UI (0-100)
        score_display = risk_float * 100
        is_mal = risk_float > 0.6
        
        metadata = {
            "SID": str(proc.get("SessionId", "0")),
            "CommandLine": proc.get("CommandLine", ""),
            "SHAP": float(f"{score_display:.1f}"),
            "FLOSS": insights["floss"],
            "CAPA": insights["capa"],
            "Malicious": is_mal
        }
        
        neo4j_conn.insert_process(dump_id, pid, proc.get("PPID", 0), proc.get("ImageFileName"), metadata)

    # 5. Network Ingestion
    for conn in telemetry.get("windows.netscan", []):
        neo4j_conn.insert_network_connection(
            dump_id, conn.get("PID"),
            conn.get("LocalAddr", "0.0.0.0"), conn.get("LocalPort", 0),
            conn.get("ForeignAddr", "0.0.0.0"), conn.get("ForeignPort", 0),
            conn.get("Proto", "TCP")
        )

    # 6. Save Case Report
    case_dir = workspace_path("cases")
    case_path = case_dir / f"{dump_id}.json"
    max_score = max(all_scores) if all_scores else 0
    report = {
        "dump_id": dump_id,
        "timestamp": time.time(),
        "aggregate_risk_score": max_score * 100,
        "telemetry": telemetry,
        "binary_insights": binary_insights
    }
    with open(case_path, "w") as f:
        json.dump(report, f, indent=2)
    broadcast_log(f"Forensic case saved: {case_path}")

    save_session(str(self.request.id), dump_id, "COMPLETED", {"risk_score": max_score * 100})
    
    self.update_state(state='SUCCESS', meta={'progress': 100})
    return {"status": "SUCCESS", "dump_id": dump_id}
