from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import shutil
from pathlib import Path

from celery.result import AsyncResult
from core.celery_app import celery_app
from core.dispatcher import process_memory_dump
from core.db import neo4j_conn
from core.workspace import get_workspace, set_workspace, migrate_workspace, workspace_path
from core.session import load_session, save_session, clear_session

app = FastAPI(title="MemHunt Core API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ───────────── Workspace endpoints ─────────────

@app.get("/api/v1/workspace")
async def read_workspace():
    """Return the current workspace path and all resolved subdir paths."""
    return get_workspace()

@app.post("/api/v1/workspace")
async def update_workspace(path: str, migrate: bool = False):
    """
    Change the workspace directory.
    migrate=true moves all existing managed files (dumps/cases/symbols/models) to the new path.
    """
    try:
        old_ws = get_workspace()
        if migrate:
            result = migrate_workspace(old_ws["path"], path)
        else:
            result = set_workspace(path)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/workspace/migrate")
async def do_migrate(old_path: str, new_path: str):
    """Explicitly migrate files from old workspace path to a new one."""
    try:
        return migrate_workspace(old_path, new_path)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ───────────── Session endpoints ─────────────

@app.get("/api/v1/session")
async def get_session():
    """Return the last persisted investigation session (for browser reconnect on refresh)."""
    return load_session()

@app.post("/api/v1/session")
async def write_session(task_id: str, dump_id: str, status: str):
    save_session(task_id, dump_id, status)
    return {"ok": True}

# ───────────── Core endpoints ─────────────

@app.get("/")
async def status():
    return {"status": "MemHunt Backend Online. Lucy Engine standby."}

@app.post("/api/v1/ingest")
async def ingest_dump(
    file: UploadFile = File(...),
    triage: bool = Form(True),
    network: bool = Form(True),
    stealth: bool = Form(True)
):
    # Resolve the dump directory dynamically from workspace config
    dump_dir = workspace_path("dumps")
    safe_name = file.filename.replace(" ", "_")
    target = dump_dir / safe_name
    try:
        with open(target, "wb+") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        settings = {"triage": triage, "network": network, "stealth": stealth}
        target_path_str = str(target.absolute())
        task = process_memory_dump.delay(target_path_str, settings)
        
        # Persist session immediately on ingest so refresh can reconnect
        save_session(task.id, safe_name, "PENDING")
        
        return {
            "status": "success", 
            "file": safe_name,
            "task_id": task.id,
            "message": "Memory dump ingested successfully. Lucy AI Engine is prioritizing extraction."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/task/{task_id}")
async def get_task_status(task_id: str):
    task_result = AsyncResult(task_id, app=celery_app)
    return {
        "task_id": task_id,
        "status": task_result.status,
        "result": task_result.result if task_result.ready() else None
    }

@app.get("/api/v1/graph/{dump_id}")
async def get_graph(dump_id: str):
    data = neo4j_conn.get_graph_data(dump_id)
    return data

@app.get("/api/v1/node/{dump_id}/{pid}")
async def get_node_metadata(dump_id: str, pid: int):
    details = neo4j_conn.get_node_details(dump_id, pid)
    if not details:
        raise HTTPException(status_code=404, detail="Node metadata missing.")
    return details

@app.get("/api/v1/timeline/{dump_id}")
async def get_timeline(dump_id: str):
    return neo4j_conn.get_timeline(dump_id)

@app.get("/api/v1/vad/{dump_id}")
async def get_vad(dump_id: str):
    return neo4j_conn.get_vad_blocks(dump_id)

@app.get("/api/v1/cases")
async def get_cases():
    return neo4j_conn.get_all_cases()

@app.delete("/api/v1/graph")
async def wipe_graph():
    """Wipe all Neo4j nodes and clear the session."""
    try:
        neo4j_conn.wipe_all()
        clear_session()
        return {"status": "Graph wiped successfully."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
