"""
seed_db.py — Development seed utility.
Wipes Neo4j and seeds a mock malware chain for UI testing without a real memory dump.

Usage:
  docker compose exec backend python seed_db.py

Injects:
  explorer.exe (PID 4)           → SAFE   (score 0.05)
       └── svchost.exe (PID 1234)   → SAFE   (score 0.15)
               └── unknown_payload.exe (PID 5678) → MALICIOUS (score 0.92, 4 RWX segments)
                        └── C2 connection: 185.15.5.5:4444 (TCP)
"""
import os
import sys
import logging
from neo4j import GraphDatabase

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "memhunt_admin")
DUMP_ID = "seed_demo_001.raw"

try:
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    driver.verify_connectivity()
    logger.info(f"Connected to Neo4j at {NEO4J_URI}")
except Exception as e:
    logger.error(f"Cannot connect to Neo4j: {e}")
    sys.exit(1)

with driver.session() as session:
    # Wipe all existing data
    session.run("MATCH (n) DETACH DELETE n")
    logger.info("Graph wiped.")

    # Seed: MemoryDump root node
    session.run("MERGE (d:MemoryDump {id: $id})", id=DUMP_ID)

    # Seed: process chain with forensic metadata
    processes = [
        {
            "pid": 4,    "ppid": 0,    "name": "explorer.exe",
            "score": 0.05, "verdict": "SAFE",      "malicious": False,
            "rwx": 0, "cmdline": "C:\\Windows\\explorer.exe",
            "reasoning": ["No forensic anomalies detected."],
            "capa": [], "floss": [],
        },
        {
            "pid": 1234, "ppid": 4,    "name": "svchost.exe",
            "score": 0.15, "verdict": "SAFE",      "malicious": False,
            "rwx": 0, "cmdline": "C:\\Windows\\System32\\svchost.exe -k netsvcs",
            "reasoning": ["No forensic anomalies detected."],
            "capa": [], "floss": [],
        },
        {
            "pid": 5678, "ppid": 1234, "name": "unknown_payload.exe",
            "score": 0.92, "verdict": "MALICIOUS", "malicious": True,
            "rwx": 4, "cmdline": "C:\\Users\\TEMP\\unknown_payload.exe --persist",
            "reasoning": [
                "Forensic: Memory injection detected (Malfind/COW)",
                "Forensic: 4 RWX segments found",
                "Behavioral: Suspicious parent-child link (svchost.exe -> unknown_payload.exe)",
                "ML: Tabular model flagged process structure (score: 0.91)",
            ],
            "capa": [
                "T1055 - process injection",
                "T1071 - application layer protocol",
                "T1082 - system information discovery",
            ],
            "floss": [
                "http://185.15.5.5:4444/gate.php",
                "cmd.exe /c whoami",
                "SYSTEM\\CurrentControlSet\\Services",
                "Mozilla/5.0 (compatible; MSIE 9.0)",
            ],
        },
    ]

    for p in processes:
        session.run("""
            MERGE (dump:MemoryDump {id: $dump_id})
            MERGE (proc:Process {pid: $pid, dump_id: $dump_id})
              ON CREATE SET
                proc.name = $name,
                proc.score = $score,
                proc.verdict = $verdict,
                proc.is_malicious = $malicious,
                proc.rwx_segments = $rwx,
                proc.sid = 'S-1-5-18',
                proc.cmdline = $cmdline,
                proc.reasoning = $reasoning,
                proc.floss_strings = $floss,
                proc.capa_hits = $capa
            MERGE (dump)-[:CONTAINS]->(proc)
        """,
        dump_id=DUMP_ID, pid=p["pid"], name=p["name"], score=p["score"],
        verdict=p["verdict"], malicious=p["malicious"], rwx=p["rwx"],
        cmdline=p["cmdline"], reasoning=p["reasoning"], floss=p["floss"], capa=p["capa"],
        )

        if p["ppid"] > 0:
            session.run("""
                MATCH (parent:Process {pid: $ppid, dump_id: $dump_id})
                MATCH (child:Process {pid: $pid, dump_id: $dump_id})
                MERGE (parent)-[:SPAWNED]->(child)
            """, ppid=p["ppid"], pid=p["pid"], dump_id=DUMP_ID)

    # Seed: C2 network connection from unknown_payload.exe
    session.run("""
        MATCH (proc:Process {pid: 5678, dump_id: $dump_id})
        MERGE (ip:RemoteIP {address: '185.15.5.5'})
        MERGE (proc)-[:CONNECTED_TO {
            local_ip: '10.0.0.5',
            local_port: 49152,
            remote_port: 4444,
            protocol: 'TCP'
        }]->(ip)
    """, dump_id=DUMP_ID)

logger.info("")
logger.info("Seed data committed:")
logger.info(f"  Dump ID : {DUMP_ID}")
logger.info(f"  explorer.exe       PID=4     score=0.05  SAFE")
logger.info(f"  svchost.exe        PID=1234  score=0.15  SAFE")
logger.info(f"  unknown_payload    PID=5678  score=0.92  MALICIOUS → 185.15.5.5:4444")
logger.info("")
logger.info("Open MemHunt UI → Browse Case History → seed_demo_001.raw → Restore Session Topology")

driver.close()
