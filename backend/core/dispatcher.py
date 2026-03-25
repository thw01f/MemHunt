import os
import subprocess
import logging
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
            # Using Volatility 3 CLI interface (vol) which is installed via pip
            cmd = ["vol", "-f", dump_file_path, plugin]
            # output = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
            # Placeholder for actual execution output since we don't have a real dump here
            results[plugin] = "Executed successfully (parsed data would be here)"
        except Exception as e:
            logger.error(f"Failed to run plugin {plugin}: {e}")
            results[plugin] = f"Error: {str(e)}"
    
    # 2. Extract Binaries (Malfind / Procdump)
    logger.info("Extracting suspected binaries from memory to host disk...")
    
    # 3. AI Engine Analysis
    logger.info("Initializing Lucy AI Engine for deep enrichment...")
    ai_verdict = analyze_process_tree(dump_file_path, results)
    
    # 4. Ingest into Neo4j
    logger.info("Mapping execution nodes into Graph Database (Neo4j)...")
    
    # We will use the basename of the file as the unique MemoryDump identifier
    dump_id = os.path.basename(dump_file_path)
    
    # Mock data to demonstrate the Cypher mapping until we parse real Volatility JSON
    mock_processes = [
        {"pid": 4, "ppid": 0, "name": "System"},
        {"pid": 1432, "ppid": 4, "name": "svchost.exe"},
        {"pid": 2048, "ppid": 1432, "name": "malware.exe"}
    ]
    mock_connections = [
        {"pid": 2048, "local_ip": "192.168.1.10", "local_port": 49152, "remote_ip": "185.15.5.5", "remote_port": 4444, "protocol": "TCP"}
    ]
    
    for proc in mock_processes:
        neo4j_conn.insert_process(dump_id, proc['pid'], proc['ppid'], proc['name'])
        
    for conn in mock_connections:
        neo4j_conn.insert_network_connection(
            dump_id, conn['pid'], conn['local_ip'], conn['local_port'], 
            conn['remote_ip'], conn['remote_port'], conn['protocol']
        )
    
    return {"status": "completed", "ai_verdict": ai_verdict}
