from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import shutil
from pathlib import Path

from core.dispatcher import process_memory_dump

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
async def ingest_dump(file: UploadFile = File(...)):
    safe_name = file.filename.replace(" ", "_")
    target = DUMP_DIR / safe_name
    try:
        with open(target, "wb+") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        # Trigger Celery asynchronous task
        target_path_str = str(target.absolute())
        task = process_memory_dump.delay(target_path_str)
        
        return {
            "status": "success", 
            "file": safe_name,
            "task_id": task.id,
            "message": "Memory dump ingested successfully. Lucy AI Engine is prioritizing extraction."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
