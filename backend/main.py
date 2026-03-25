from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import shutil
from pathlib import Path

from celery.result import AsyncResult
from core.celery_app import celery_app
from core.dispatcher import process_memory_dump
from core.db import neo4j_conn

app = FastAPI(title="MemHunt Core API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DUMP_DIR = Path("/app/dumps")
DUMP_DIR.mkdir(parents=True, exist_ok=True)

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
    safe_name = file.filename.replace(" ", "_")
    target = DUMP_DIR / safe_name
    try:
        with open(target, "wb+") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        settings = {"triage": triage, "network": network, "stealth": stealth}
            
        # Trigger Celery asynchronous task
        target_path_str = str(target.absolute())
        task = process_memory_dump.delay(target_path_str, settings)
        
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
