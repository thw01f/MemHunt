from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import shutil
import os
from .extractor import mock_volatility_extraction
from .graph_builder import json_to_hetero_data
from .model import HeteroGNN
from .database import db
from .graph_store import GraphStore
import torch

app = FastAPI(title="MemHunter-GNN Backend")

# Setup CORS for React Frontend
origins = [
    "http://localhost:3000",
    "http://localhost:5173", # Vite default
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Model
# hidden=32, out=1 (anomaly score), 2 layers
model = HeteroGNN(hidden_channels=32, out_channels=1)

# Initialize Storage
graph_store = GraphStore()

@app.on_event("startup")
async def startup_event():
    db.connect()

@app.on_event("shutdown")
async def shutdown_event():
    db.close()

@app.post("/analyze")
async def analyze_memory_dump(file: UploadFile = File(...)):
    # 1. Save file (Mocking: We just need the path or existence)
    upload_dir = "uploads"
    os.makedirs(upload_dir, exist_ok=True)
    file_path = f"{upload_dir}/{file.filename}"
    
    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
        
    # 2. Extract Data (Mock Volatility)
    raw_json = mock_volatility_extraction(file_path)
    
    # 3. Build Graph
    hetero_data = json_to_hetero_data(raw_json)
    
    # 4. Run Inference
    anomaly_scores = model.get_anomaly_scores(hetero_data)
    
    # 5. Format Response for Frontend
    # We need to merge the raw structure with the scores
    
    nodes = []
    links = []
    
    # Process Nodes
    for p in raw_json['processes']:
        # ID convention: "p_{pid}"
        node_id = f"p_{p['pid']}"
        score = anomaly_scores.get(p['pid'], 0.0)
        
        nodes.append({
            "id": node_id,
            "name": p['name'],
            "type": "process",
            "val": 5, # Visual size
            "anomaly_score": score, 
            "details": f"PID: {p['pid']}, Parent: {p['parent_pid']}"
        })
        
    # Network Nodes
    unique_ips = set(c['dst_ip'] for c in raw_json['connections'])
    for ip in unique_ips:
        node_id = f"ip_{ip}"
        nodes.append({
            "id": node_id,
            "name": ip,
            "type": "network",
            "val": 3,
            "anomaly_score": 0.0, # Network nodes don't get scores in this simplified model
            "details": f"IP: {ip}"
        })
        
    # Edges
    for p in raw_json['processes']:
        if p['parent_pid'] != 0: # 0 is usually null/system root in this context
            links.append({
                "source": f"p_{p['parent_pid']}",
                "target": f"p_{p['pid']}",
                "type": "creates"
            })
            
    for c in raw_json['connections']:
        links.append({
            "source": f"p_{c['pid']}",
            "target": f"ip_{c['dst_ip']}",
            "type": "connects"
        })

    # 6. Save to Neo4j
    scan_id = graph_store.save_scan(nodes, links, {
        "total_processes": len(raw_json['processes'])
    })

    return {
        "scan_id": scan_id,
        "nodes": nodes,
        "links": links,
        "metadata": {
            "total_processes": len(raw_json['processes']),
            "total_connections": len(raw_json['connections'])
        }
    }

@app.get("/history")
async def get_history():
    return graph_store.get_recent_scans()

@app.get("/scan/{scan_id}")
async def get_scan(scan_id: str):
    return graph_store.get_scan_graph(scan_id)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
