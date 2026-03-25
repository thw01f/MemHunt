from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import shutil
from pathlib import Path

app = FastAPI(title="MemHunt Core API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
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
        return {"status": "success", "file": safe_name}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
