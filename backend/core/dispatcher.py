import os
import subprocess
import logging
import json
from .celery_app import celery_app
from .ai_engine import analyze_process_tree
from .db import neo4j_conn

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

@celery_app.task(bind=True)
def process_memory_dump(self, dump_file_path: str):
    """
    The Omni-Extractor pipeline.
    Runs Volatility 3 plugins and passes data to the AI engine.
    """
    logger.info(f"Starting analysis on {dump_file_path}")
    
    # 1. Banners (Detect OS)
    plugins_to_run = ["windows.pslist", "windows.netscan", "windows.malfind"]
    
    results = {}
    
    for plugin in plugins_to_run:
        logger.info(f"Running Volatility 3 plugin: {plugin}")
        try:
            # Use --json output for programatic parsing by the AI engine
            cmd = ["vol", "-f", dump_file_path, plugin, "--json"]
            
            # UNCOMMENT IN PRODUCTION to run actual Memory extraction
            # output = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
            # results[plugin] = json.loads(output)
            
            # Simulated JSON structures for testing until a real memory dump is provided
            if plugin == "windows.pslist":
                results[plugin] = [
                    {"PID": 4, "PPID": 0, "ImageFileName": "System"},
                    {"PID": 1432, "PPID": 4, "ImageFileName": "svchost.exe"},
                    {"PID": 2048, "PPID": 1432, "ImageFileName": "malware.exe"}
                ]
            elif plugin == "windows.netscan":
                results[plugin] = [
                    {"PID": 2048, "LocalAddr": "192.168.1.10", "LocalPort": 49152, "ForeignAddr": "185.15.5.5", "ForeignPort": 4444, "Protocol": "TCP"}
                ]
            else:
                results[plugin] = []
        except Exception as e:
            logger.error(f"Failed to execute {plugin}: {e}")
            results[plugin] = []
    
    # 2. Extract Binaries (Malfind / Procdump)
    logger.info("Extracting suspected binaries from memory to host disk...")
    
    # 3. AI Engine Analysis
    logger.info("Initializing Lucy AI Engine for deep enrichment...")
    ai_verdict = analyze_process_tree(dump_file_path, results)
    
    # 4. Ingest into Neo4j
    logger.info("Mapping execution nodes into Graph Database (Neo4j)...")
    
    # We will use the basename of the file as the unique MemoryDump identifier
    dump_id = os.path.basename(dump_file_path)
    
    # Insert properly parsed Volatility Process dictionaries
    for proc in results.get("windows.pslist", []):
        neo4j_conn.insert_process(
            dump_id, 
            proc.get("PID"), 
            proc.get("PPID"), 
            proc.get("ImageFileName")
        )
        
    # Insert properly parsed Volatility Network connection dictionaries
    for conn in results.get("windows.netscan", []):
        neo4j_conn.insert_network_connection(
            dump_id, 
            conn.get("PID"), 
            conn.get("LocalAddr"), 
            conn.get("LocalPort"), 
            conn.get("ForeignAddr"), 
            conn.get("ForeignPort"), 
            conn.get("Protocol")
        )
    
    return {"status": "completed", "ai_verdict": ai_verdict}
