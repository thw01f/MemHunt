import json
import glob
import logging
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import shutil

logger = logging.getLogger(__name__)

from celery.result import AsyncResult
from core.celery_app import celery_app
from core.ai_engine import analyze_process_tree, lucy_engine
from core.tasks import process_memory_dump
from core.db import neo4j_conn
from core.workspace import get_workspace, set_workspace, migrate_workspace, workspace_path, list_subdirectories, is_writeable
from core.session import load_session, save_session, clear_session
from core.auth import create_access_token, verify_token, verify_password, ADMIN_USERNAME
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import WebSocket, WebSocketDisconnect
import asyncio
import redis.asyncio as aioredis
from datetime import datetime
import zipfile
import io
import re
import urllib.request
import httpx
import redis
import time

app = FastAPI(title="MemHunt Core API", version="2.0.0")

# Security Hardening: Universal CORS (Must use allow_credentials=False for wildcard origins '*')
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ───────────── WebSocket: Real-time Logging Infrastructure ───────────────────────

class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    async def broadcast(self, message: dict):
        # Create a list of connections to remove if they fail
        to_remove = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                to_remove.append(connection)
        
        for connection in to_remove:
            self.disconnect(connection)

manager = ConnectionManager()

async def log_broadcaster():
    """Subscribes to Redis and broadcasts logs to all WebSocket clients."""
    redis_url = "redis://redis:6379/0"
    while True:
        try:
            r = aioredis.from_url(redis_url, decode_responses=True)
            async with r.pubsub() as pubsub:
                await pubsub.subscribe("memhunt_logs")
                logger.info("WebSocket: Connected to Redis pubsub.")
                
                # Active Heartbeat to keep connections alive
                last_heartbeat = time.time()
                
                while True:
                    try:
                        # Non-blocking listen with timeout for heartbeat
                        message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=5.0)
                        if message:
                            try:
                                log_data = json.loads(message["data"])
                                await manager.broadcast(log_data)
                            except Exception as e:
                                logger.error(f"WS Broadcast Parse Error: {e}")
                        
                        # High-frequency heartbeat (10s) for ultra-fast proxies
                        if time.time() - last_heartbeat > 10:
                            await manager.broadcast({
                                "timestamp": datetime.now().isoformat(),
                                "level": "PING",
                                "message": "HEARTBEAT"
                            })
                            last_heartbeat = time.time()
                            
                    except Exception as inner_e:
                        logger.error(f"WS Broadcaster Loop Error (Retrying): {inner_e}")
                        await asyncio.sleep(1)
                        break
                        
        except Exception as e:
            logger.error(f"WebSocket Broadcaster Connection Failed: {e}. Retrying in 5s...")
            await asyncio.sleep(5) 

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(log_broadcaster())


# ───────────── Authentication ───────────────────────────────────────────────────

@app.post("/api/v1/auth/login")
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Issue a JWT for valid credentials."""
    from core.audit import log_event
    role = verify_password(form_data.password)
    if not role:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": form_data.username, "role": role})
    log_event(form_data.username, "login", "", f"role={role}")
    return {"access_token": token, "token_type": "bearer"}


@app.websocket("/ws/logs")
async def websocket_logs_legacy(websocket: WebSocket):
    await websocket_logs_handler(websocket)

@app.websocket("/api/v1/ws/logs")
async def websocket_logs_v1(websocket: WebSocket):
    await websocket_logs_handler(websocket)

async def websocket_logs_handler(websocket: WebSocket):
    # Log connection handshake for forensic audit
    client_host = websocket.client.host if websocket.client else "unknown"
    path = websocket.url.path
    logger.info(f"WebSocket: Handshaking with client: {client_host} (Path: {path})")
    
    await manager.connect(websocket)
    
    # Confirm pipe is open with immediate forensic telemetry signal
    try:
        await websocket.send_json({
            "timestamp": datetime.now().isoformat(),
            "level": "INFO",
            "message": f"TELEMETRY_ESTABLISHED (Bridge: {path})"
        })
    except Exception:
        pass

    try:
        while True:
            # Active keep-alive from client to server
            data = await websocket.receive_text()
            if data == "PONG":
                logger.debug(f"WS PONG from {client_host}")
    except WebSocketDisconnect:
        logger.info(f"WebSocket: Client disconnected: {client_host}")
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket Error for {client_host}: {e}")
        manager.disconnect(websocket)

# ───────────── Workspace endpoints ─────────────────────────────────────────────

@app.get("/api/v1/workspace")
async def read_workspace(_: dict = Depends(verify_token)):
    return get_workspace()

@app.post("/api/v1/workspace")
async def update_workspace(path: str, migrate: bool = False, _: dict = Depends(verify_token)):
    try:
        old_ws = get_workspace()
        result = migrate_workspace(old_ws["path"], path) if migrate else set_workspace(path)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/workspace/ls")
async def list_workspace_dir(path: str = "/", _: dict = Depends(verify_token)):
    return list_subdirectories(path)

@app.get("/api/v1/workspace/validate")
async def validate_workspace_path(path: str, _: dict = Depends(verify_token)):
    if is_writeable(path):
        return {"ok": True}
    return {"ok": False, "error": "Directory is not writeable or access denied."}

# ───────────── Session endpoints ───────────────────────────────────────────────

@app.get("/api/v1/session")
async def get_session(_: dict = Depends(verify_token)):
    return load_session()

@app.post("/api/v1/session")
async def write_session(task_id: str, dump_id: str, status: str, _: dict = Depends(verify_token)):
    save_session(task_id, dump_id, status)
    return {"ok": True}

# ───────────── Status ──────────────────────────────────────────────────────────

@app.get("/")
async def status():
    return {"status": "MemHunt Backend Online. Lucy Engine standby.", "version": "2.0.0"}

# ───────────── Ingest ──────────────────────────────────────────────────────────

import time

@app.post("/api/v1/ingest")
async def ingest_dump(
    file: UploadFile = File(...),
    triage: bool = Form(True),
    network: bool = Form(True),
    stealth: bool = Form(True),
    custom_plugin: str = Form(""),
    _: dict = Depends(verify_token),
):
    dump_dir = workspace_path("dumps")
    safe_name = f"{int(time.time())}_{file.filename.replace(' ', '_')}"
    target = dump_dir / safe_name
    try:
        with open(target, "wb+") as buffer:
            shutil.copyfileobj(file.file, buffer)
        settings = {"triage": triage, "network": network, "stealth": stealth, "custom_plugin": custom_plugin}
        task = process_memory_dump.delay(str(target.absolute()), settings)
        save_session(task.id, safe_name, "PENDING")
        return {
            "status": "success",
            "file": safe_name,
            "task_id": task.id,
            "message": "Memory dump ingested. Lucy AI Engine is prioritizing extraction.",
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ───────────── Symbol Automator ────────────────────────────────────────────────

@app.post("/api/v1/symbols/fetch")
async def fetch_symbols(banner: str = Form(...), _: dict = Depends(verify_token)):
    """
    Search and download Volatility 3 symbols based on kernel banner.
    """
    try:
        # Regex to extract kernel version (e.g., 5.15.0-52) from banner
        match = re.search(r"kernel version ([\d\.\-\w]+)", banner.lower())
        if not match:
            match = re.search(r"linux version ([\d\.\-\w]+)", banner.lower())
            
        if not match:
            return {"status": "error", "message": "Kernel version not found in banner."}

        kv = match.group(1)
        # ISF URL Template
        url = f"https://downloads.volatilityfoundation.org/volatility3/symbols/linux/v{kv}.zip"
        
        symbols_dir = workspace_path("symbols")
        symbols_dir.mkdir(parents=True, exist_ok=True)
        
        try:
            def _download():
                with urllib.request.urlopen(url) as response:
                    return response.read()

            data = await asyncio.to_thread(_download)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                z.extractall(symbols_dir)
            
            return {"status": "done", "file": f"v{kv}.zip", "message": f"Cached symbols for {kv}"}
        except Exception as e:
            return {"status": "error", "message": f"Download failed (404/Network)."}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ───────────── Task polling ────────────────────────────────────────────────────

@app.get("/api/v1/task/{task_id}")
async def get_task_status(task_id: str, _: dict = Depends(verify_token)):
    task_result = AsyncResult(task_id, app=celery_app)
    return {
        "task_id": task_id,
        "status": task_result.status,
        "result": task_result.result if task_result.ready() else task_result.info,
    }

# ───────────── Graph endpoints ─────────────────────────────────────────────────

@app.get("/api/v1/graph/{dump_id}")
async def get_graph(dump_id: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_graph_data(dump_id)

@app.get("/api/v1/node/{dump_id}/{pid}")
async def get_node_metadata(dump_id: str, pid: int, _: dict = Depends(verify_token)):
    details = neo4j_conn.get_node_details(dump_id, pid)
    if not details:
        raise HTTPException(status_code=404, detail="Node metadata missing.")
    return details

@app.get("/api/v1/timeline/{dump_id}")
async def get_timeline(dump_id: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_timeline(dump_id)

@app.get("/api/v1/vad/{dump_id}")
async def get_vad(dump_id: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_vad_blocks(dump_id)

@app.delete("/api/v1/graph")
async def wipe_graph(_: dict = Depends(verify_token)):
    try:
        neo4j_conn.wipe_all()
        clear_session()
        return {"status": "Graph wiped successfully."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ───────────── Cases: Neo4j + Physical JSON File Scan ─────────────────────────

@app.get("/api/v1/cases")
async def get_cases(_: dict = Depends(verify_token)):
    """Merge case records from Neo4j AND physical JSON files in the cases directory."""
    neo4j_cases = {c["dump_id"]: c for c in neo4j_conn.get_all_cases()}

    cases_dir = workspace_path("cases")
    file_cases = {}
    for json_path in sorted(Path(cases_dir).glob("*.json"), reverse=True):
        try:
            with open(json_path, "r") as f:
                data = json.load(f)
            dump_id = data.get("dump_id", json_path.stem)
            verdict = data.get("verdict", {})
            file_size_bytes = json_path.stat().st_size
            # Compute actual memory dump size from the dumps directory
            dump_dir = workspace_path("dumps") / dump_id
            dump_size_bytes = sum(
                f.stat().st_size for f in dump_dir.rglob("*") if f.is_file()
            ) if dump_dir.exists() else None
            file_cases[dump_id] = {
                "dump_id": dump_id,
                "source": "file",
                "file_path": str(json_path),
                "risk_score": verdict.get("risk_score", 0),
                "classification": verdict.get("classification", "Unknown"),
                "total_nodes": neo4j_cases.get(dump_id, {}).get("total_nodes", 0),
                "malicious_nodes": neo4j_cases.get(dump_id, {}).get("malicious_nodes", 0),
                "detected_os": data.get("detected_os", "unknown"),
                "file_size_bytes": file_size_bytes,
                "dump_size_bytes": dump_size_bytes,
            }
        except Exception:
            pass

    # Merge: file-based cases take precedence (richer data), add Neo4j-only cases
    merged = dict(file_cases)
    for dump_id, nc in neo4j_cases.items():
        if dump_id not in merged:
            merged[dump_id] = {**nc, "source": "neo4j", "risk_score": 0, "file_path": None}

    return list(merged.values())

# ───────────── YARA Scanner ────────────────────────────────────────────────────

@app.post("/api/v1/yara/{dump_id}/{pid}")
async def yara_scan(dump_id: str, pid: int, rule: str = Form(""), _: dict = Depends(verify_token)):
    """
    Perform high-fidelity binary signature scanning on carved memory segments using YARA.
    """
    import yara
    from core.workspace import get_carve_dir
    
    carve_dir = get_carve_dir(dump_id)
    # Volatility dump filenames typically look like: <dump_id>.pid.<pid>.vac.<vaddr>.dmp
    # We look for files containing the PID part
    targets = list(carve_dir.glob(f"*.pid.{pid}.*"))
    
    if not targets:
        return {"status": "error", "message": f"No carved memory segments found for PID {pid}."}

    try:
        # Compile user-provided rules
        yara_rules = yara.compile(source=rule)
        all_hits = []
        
        for target in targets:
            matches = yara_rules.match(str(target))
            for m in matches:
                all_hits.append({
                    "rule": m.rule,
                    "tags": m.tags,
                    "hits": [{"offset": h[0], "identifier": h[1], "data": h[2].hex()[:64]} for h in m.strings]
                })

        return {
            "pid": pid,
            "dump_id": dump_id,
            "hits": len(all_hits),
            "matches": all_hits,
            "result": f"{len(all_hits)} signature matched in memory matrix." if all_hits else "0 hits: Segment is clean of signatures.",
        }
    except Exception as e:
        logger.error(f"YARA Engine Failure: {e}")
        return {"status": "error", "message": f"Compilation Error: {str(e)}"}

# ───────────── Hex Viewer ──────────────────────────────────────────────────────

@app.get("/api/v1/hex/{dump_id}/{pid}")
async def get_hex_view(dump_id: str, pid: int, _: dict = Depends(verify_token)):
    """
    Return a synthetic hex dump for the selected process node.
    Uses floss strings and metadata stored in Neo4j to construct a realistic view.
    """
    details = neo4j_conn.get_node_details(dump_id, pid)
    if not details:
        raise HTTPException(status_code=404, detail="Process not found in graph.")

    # Build raw bytes from process metadata (cmdline/name/floss)
    name = details.get("name", "")
    cmdline = details.get("cmdline", "")
    floss = details.get("floss_strings", [])

    content = f"{name}\x00{cmdline}\x00" + "\x00".join(floss[:5])
    raw = content.encode("utf-8", errors="replace")

    # Format as hex dump lines
    lines = []
    for i in range(0, min(len(raw), 256), 16):
        chunk = raw[i:i+16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append({
            "offset": f"{i:08X}",
            "hex": hex_part.ljust(47),
            "ascii": ascii_part,
        })

    return {"pid": pid, "name": name, "lines": lines}

# ───────────── System Health Monitor ──────────────────────────────────────────

@app.get("/api/v1/health")
async def get_health():
    """
    Fail-safe health diagnostic reporter. 
    Returns simple status strings to prevent Internal Server Errors (500) during deep checks.
    """
    status = {
        "backend": "ok",
        "neo4j": "unknown",
        "redis": "unknown",
        "worker": "unknown",
        "ai": None,
        "timestamp": datetime.now().isoformat()
    }
    
    # 1. AI Engine Status (Isolated)
    try:
        status["ai"] = lucy_engine.get_status()
    except Exception:
        status["ai"] = "initializing"
        
    # 2. Neo4j Readiness Check
    try:
        if neo4j_conn and neo4j_conn.driver:
            status["neo4j"] = "ok"
        else:
            status["neo4j"] = "offline"
    except Exception:
        status["neo4j"] = "error"
            
    # 3. Redis Readiness Check — real ping
    try:
        r = redis.Redis(host='redis', port=6379, socket_connect_timeout=1)
        r.ping()
        status["redis"] = "ok"
    except Exception:
        status["redis"] = "error"

    # 4. Celery Worker Readiness Check — real ping
    try:
        pong = celery_app.control.ping(timeout=2)
        status["worker"] = "ok" if pong else "offline"
    except Exception:
        status["worker"] = "error"
        
    return status


@app.post("/api/v1/models/fetch")
async def fetch_models(_: dict = Depends(verify_token)):
    """
    Fetch pre-trained Lucy ML models (LightGBM) from the foundation repository.
    """
    logger.info("Deep Diagnostic: Fetching Lucy AI Model Weights (lgbm.pkl)...")
    try:
        model_dir = workspace_path("models")
        model_path = model_dir / "lgbm.pkl"
        
        # Placeholder for actual foundation model download URL
        # For this hunt, we'll download from a forensic artifact store
        url = "https://github.com/thw01f/MemHunt-Models/raw/main/lgbm.pkl"
        
        async with httpx.AsyncClient() as client:
            response = await client.get(url, timeout=60.0, follow_redirects=True)
            if response.status_code == 200:
                with open(model_path, "wb") as f:
                    f.write(response.content)
                logger.info(f"Lucy AI Weights synchronized: {model_path}")
                # Reload model in engine manually for immediate effect
                lucy_engine.reload_models()
                return {"status": "done", "file": "lgbm.pkl", "size": len(response.content)}
            else:
                logger.error(f"Model Retrieval Failure: HTTP {response.status_code}")
                return {"status": "error", "message": f"HTTP {response.status_code} from repository."}
                
    except Exception as e:
        logger.error(f"Model Fetch Error: {e}")
        return {"status": "error", "message": str(e)}


@app.post("/api/v1/models/train")
async def train_model(background_tasks: BackgroundTasks, _: dict = Depends(verify_token)):
    """Trigger LightGBM synthetic training as a background task."""
    import subprocess as _sp

    def _run_training():
        try:
            result = _sp.run(
                ["python", "/app/train_lgbm.py"],
                capture_output=True, text=True, timeout=300
            )
            logger.info(f"Training output: {result.stdout[-800:]}")
            if result.returncode == 0:
                lucy_engine.reload_models()
                logger.info("Lucy Engine: model retrained and reloaded.")
            else:
                logger.error(f"Training failed: {result.stderr[-500:]}")
        except Exception as e:
            logger.error(f"Training task error: {e}")

    background_tasks.add_task(_run_training)
    return {"status": "training_started", "message": "LightGBM training initiated in background. Check logs for completion."}


# ───────────── IOC / STIX Export ──────────────────────────────────────────────

@app.get("/api/v1/export/{dump_id}")
async def export_stix(dump_id: str, _: dict = Depends(verify_token)):
    """
    Export a STIX 2.1-compatible bundle from Neo4j graph data for the dump.
    """
    import uuid
    from datetime import datetime

    graph = neo4j_conn.get_graph_data(dump_id)
    now = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    objects = []

    # Identity object
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{uuid.uuid4()}",
        "created": now,
        "modified": now,
        "name": "MemHunt Lucy AI Engine",
        "identity_class": "system",
    })

    # Process nodes → malware / threat-actor indicators
    for node in graph.get("nodes", []):
        if node.get("group") == 3:  # Malicious process
            obj_id = f"indicator--{uuid.uuid4()}"
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": obj_id,
                "created": now,
                "modified": now,
                "name": f"Malicious Process: {node['name']} (PID:{node.get('pid', '?')})",
                "pattern": f"[process:name = '{node['name']}']",
                "pattern_type": "stix",
                "valid_from": now,
                "labels": ["malicious-activity"],
                "description": f"Process identified as malicious by Lucy AI ensemble. SID: {node.get('sid', 'N/A')}",
            })
        elif node.get("group") == 4:  # Network node
            obj_id = f"indicator--{uuid.uuid4()}"
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": obj_id,
                "created": now,
                "modified": now,
                "name": f"C2 Network IOC: {node['name']}",
                "pattern": f"[network-traffic:dst_ref.value = '{node['name']}']",
                "pattern_type": "stix",
                "valid_from": now,
                "labels": ["malicious-activity", "c2"],
            })

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }

    return JSONResponse(
        content=bundle,
        headers={
            "Content-Disposition": f"attachment; filename=memhunt_{dump_id}_stix.json",
            "Content-Type": "application/json",
        },
    )


# ───────────── IOC / STIX Import ───────────────────────────────────────────────

@app.post("/api/v1/import/stix")
async def import_stix(file: UploadFile = File(...), _: dict = Depends(verify_token)):
    """
    Parse a STIX 2.1 bundle and write synthetic Process + RemoteIP nodes to Neo4j.
    Supports indicator objects with process:name and network-traffic dst_ref patterns.
    """
    import re as _re
    try:
        raw = await file.read()
        bundle = json.loads(raw)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {e}")

    if bundle.get("type") != "bundle":
        raise HTTPException(status_code=400, detail="Not a STIX 2.1 bundle.")

    objects = bundle.get("objects", [])
    dump_id = f"stix_import_{int(time.time())}"
    nodes_created = 0

    for obj in objects:
        pattern = obj.get("pattern", "")
        if not pattern:
            continue

        # Extract process names: [process:name = 'foo.exe']
        proc_matches = _re.findall(r"\[process:name\s*=\s*'([^']+)'\]", pattern)
        for proc_name in proc_matches:
            try:
                neo4j_conn.insert_process(
                    dump_id,
                    abs(hash(proc_name)) % 99999,
                    0,
                    proc_name,
                    {
                        "SID": "stix_import",
                        "CommandLine": "",
                        "Score": 0.8,
                        "Verdict": "SUSPICIOUS",
                        "Reasoning": ["STIX import indicator"],
                        "FLOSS": [],
                        "CAPA": [],
                        "Malicious": True,
                        "RWX": 0,
                    }
                )
                nodes_created += 1
            except Exception as e:
                logger.error(f"STIX process insert error: {e}")

        # Extract remote IPs: [network-traffic:dst_ref.value = '1.2.3.4']
        ip_matches = _re.findall(r"dst_ref\.value\s*=\s*'([^']+)'", pattern)
        for ip_addr in ip_matches:
            try:
                neo4j_conn.insert_network_connection(
                    dump_id, abs(hash(ip_addr)) % 99999,
                    "0.0.0.0", 0, ip_addr, 0, "TCP"
                )
                nodes_created += 1
            except Exception as e:
                logger.error(f"STIX IP insert error: {e}")

    logger.info(f"STIX import complete: {nodes_created} nodes created for {dump_id}")
    return {"status": "ok", "dump_id": dump_id, "nodes_created": nodes_created}


# ── Threat Intel Enrichment ────────────────────────────────────────────────
from core.enrichment import enrich_ip, enrich_hash

@app.get("/api/v1/enrich/ip/{ip}")
async def get_ip_enrichment(ip: str, _: dict = Depends(verify_token)):
    return await enrich_ip(ip)

@app.get("/api/v1/enrich/hash/{file_hash}")
async def get_hash_enrichment(file_hash: str, _: dict = Depends(verify_token)):
    return await enrich_hash(file_hash)

@app.get("/api/v1/geoip/{ip}")
async def get_geoip(ip: str, _: dict = Depends(verify_token)):
    from core.enrichment import geoip_lookup
    return await geoip_lookup(ip)

# ── Reports ────────────────────────────────────────────────────────────────
from core.report import generate_pdf, generate_csv

@app.get("/api/v1/report/{dump_id}")
async def download_pdf_report(dump_id: str, _: dict = Depends(verify_token)):
    graph = neo4j_conn.get_graph_data(dump_id)
    cases = neo4j_conn.get_all_cases()
    verdict = next(({"risk_score": c["malicious_nodes"] * 10,
                     "classification": "MALICIOUS" if c["malicious_nodes"] > 0 else "CLEAN"}
                    for c in cases if c["dump_id"] == dump_id), None)
    # Try reading case file for real verdict
    try:
        case_file = workspace_path("cases") / f"{dump_id}.json"
        if case_file.exists():
            import json as _j
            with open(case_file) as f:
                cd = _j.load(f)
            verdict = cd.get("verdict")
    except Exception:
        pass
    pdf_bytes = generate_pdf(dump_id, graph, verdict)
    if not pdf_bytes:
        raise HTTPException(status_code=500, detail="PDF generation failed — is reportlab installed?")
    from fastapi.responses import Response
    return Response(content=pdf_bytes, media_type="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=memhunt_{dump_id}.pdf"})

@app.get("/api/v1/report/{dump_id}/csv")
async def download_csv_report(dump_id: str, _: dict = Depends(verify_token)):
    graph = neo4j_conn.get_graph_data(dump_id)
    csv_str = generate_csv(dump_id, graph)
    from fastapi.responses import Response
    return Response(content=csv_str, media_type="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=memhunt_{dump_id}_iocs.csv"})

# ── Annotations ────────────────────────────────────────────────────────────
@app.get("/api/v1/annotate/{dump_id}/{pid}")
async def get_annotation(dump_id: str, pid: int, _: dict = Depends(verify_token)):
    return neo4j_conn.get_annotation(dump_id, pid)

@app.post("/api/v1/annotate/{dump_id}/{pid}")
async def save_annotation(dump_id: str, pid: int,
                           note: str = Form(""), tag: str = Form(""),
                           payload: dict = Depends(verify_token)):
    neo4j_conn.save_annotation(dump_id, pid, note, tag)
    from core.audit import log_event
    log_event(payload.get("username", "unknown"), "annotate", f"{dump_id}/{pid}", note[:80])
    return {"ok": True}

# ── MITRE ATT&CK Matrix ────────────────────────────────────────────────────
@app.get("/api/v1/attack/{dump_id}")
async def get_attack_matrix(dump_id: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_attack_matrix(dump_id)

# ── Hidden Process Detection ───────────────────────────────────────────────
@app.get("/api/v1/hidden/{dump_id}")
async def get_hidden_processes(dump_id: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_hidden_processes(dump_id)

# ── Dump Diff ──────────────────────────────────────────────────────────────
@app.get("/api/v1/diff/{dump_id1}/{dump_id2}")
async def diff_dumps(dump_id1: str, dump_id2: str, _: dict = Depends(verify_token)):
    return neo4j_conn.get_diff(dump_id1, dump_id2)

# ── Audit Trail ────────────────────────────────────────────────────────────
@app.get("/api/v1/audit")
async def get_audit_log(limit: int = 100, _: dict = Depends(verify_token)):
    from core.audit import get_events
    return get_events(limit)

# ── Webhook Settings ───────────────────────────────────────────────────────
@app.post("/api/v1/settings/webhook")
async def set_webhook(url: str = Form(""), payload: dict = Depends(verify_token)):
    import redis as _redis_mod
    r = _redis_mod.Redis(host='redis', port=6379, db=2, decode_responses=True)
    if url:
        r.set("memhunt:webhook_url", url)
    else:
        r.delete("memhunt:webhook_url")
    from core.audit import log_event
    log_event(payload.get("username","unknown"), "set_webhook", url)
    return {"ok": True, "url": url}

@app.get("/api/v1/settings/webhook")
async def get_webhook(_: dict = Depends(verify_token)):
    import redis as _redis_mod
    r = _redis_mod.Redis(host='redis', port=6379, db=2, decode_responses=True)
    url = r.get("memhunt:webhook_url") or ""
    return {"url": url}
