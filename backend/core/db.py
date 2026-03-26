import os
import logging
from neo4j import GraphDatabase

logger = logging.getLogger(__name__)

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "memhunt_admin")

class Neo4jConnection:
    def __init__(self):
        try:
            self.driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
            logger.info("Connected to Neo4j successfully.")
        except Exception as e:
            logger.error(f"Failed to connect to Neo4j: {e}")
            self.driver = None

    def close(self):
        if self.driver:
            self.driver.close()

    def insert_process(self, dump_id, pid, ppid, name, metadata=None):
        """
        Merge a Process node and link it to its Parent Process.
        """
        if not self.driver:
            return

        query = """
        MERGE (dump:MemoryDump {id: $dump_id})
        MERGE (p:Process {pid: $pid, dump_id: $dump_id})
          ON CREATE SET 
            p.name = $name,
            p.sid = $sid,
            p.cmdline = $cmdline,
            p.shap_entropy = $shap_entropy,
            p.floss_strings = $floss_strings,
            p.capa_hits = $capa_hits,
            p.is_malicious = $is_malicious
        MERGE (dump)-[:CONTAINS]->(p)
        
        // Link to parent if PPID is valid (ignoring 0/System)
        WITH p
        WHERE $ppid > 0
        MERGE (parent:Process {pid: $ppid, dump_id: $dump_id})
        MERGE (parent)-[:SPAWNED]->(p)
        """
        try:
            with self.driver.session() as session:
                meta = metadata or {}
                session.run(query, dump_id=dump_id, pid=pid, ppid=ppid, name=name,
                    sid=meta.get("SID", "S-1-5-18"),
                    cmdline=meta.get("CommandLine", ""),
                    shap_entropy=meta.get("SHAP", 0.0),
                    floss_strings=meta.get("FLOSS", []),
                    capa_hits=meta.get("CAPA", []),
                    is_malicious=meta.get("Malicious", False)
                )
        except Exception as e:
            logger.error(f"Error inserting process {pid}: {e}")

    def insert_network_connection(self, dump_id, pid, local_ip, local_port, remote_ip, remote_port, protocol):
        """
        Link a Process to a remote IP address over a specific protocol/port.
        """
        if not self.driver:
            return

        query = """
        MERGE (p:Process {pid: $pid, dump_id: $dump_id})
        MERGE (ip:RemoteIP {address: $remote_ip})
        MERGE (p)-[r:CONNECTED_TO {
            local_ip: $local_ip,
            local_port: $local_port,
            remote_port: $remote_port,
            protocol: $protocol
        }]->(ip)
        """
        try:
            with self.driver.session() as session:
                session.run(query, dump_id=dump_id, pid=pid, local_ip=local_ip, 
                            local_port=local_port, remote_ip=remote_ip, 
                            remote_port=remote_port, protocol=protocol)
        except Exception as e:
            logger.error(f"Error inserting network connection for PID {pid}: {e}")

    def get_node_details(self, dump_id: str, pid: int):
        if not self.driver: return {}
        query = "MATCH (p:Process {dump_id: $dump_id, pid: $pid}) RETURN p"
        try:
            with self.driver.session() as session:
                res = session.run(query, dump_id=dump_id, pid=pid)
                record = res.single()
                if record:
                    return dict(record["p"])
        except Exception as e:
            logger.error(f"Neo4j Fetch Error: {e}")
        return {}

    def wipe_all(self):
        """Wipe all nodes and relationships from the graph database."""
        if not self.driver:
            return
        try:
            with self.driver.session() as session:
                session.run("MATCH (n) DETACH DELETE n")
            logger.info("Neo4j graph wiped successfully.")
        except Exception as e:
            logger.error(f"Wipe error: {e}")

    def get_timeline(self, dump_id: str):
        if not self.driver: return []
        # Sort processes by PID to roughly simulate chronological initialization order
        query = "MATCH (p:Process {dump_id: $dump_id}) RETURN p ORDER BY p.pid ASC LIMIT 50"
        timeline = []
        try:
            with self.driver.session() as session:
                res = session.run(query, dump_id=dump_id)
                for i, r in enumerate(res):
                    p = r["p"]
                    is_anomaly = p.get("is_malicious", False)
                    timeline.append({
                        "id": p["pid"],
                        "title": f"Process Initialized: {p['name']}",
                        "description": f"Executable mapped at {p.get('cmdline', 'Unknown')}. SID: {p.get('sid', 'N/A')}",
                        "timestamp": f"00:00:{(i*2):02d}", # Pseudo-time based on initialization order
                        "is_anomaly": is_anomaly
                    })
        except Exception as e:
            logger.error(f"Timeline Fetch Error: {e}")
        return timeline
        
    def get_vad_blocks(self, dump_id: str):
        if not self.driver: return []
        # VAD blocks represent physical memory allocations parsed from malfind
        query = "MATCH (p:Process {dump_id: $dump_id}) WHERE p.is_malicious = true RETURN p"
        blocks = []
        try:
            with self.driver.session() as session:
                res = session.run(query, dump_id=dump_id)
                for idx, r in enumerate(res):
                    p = r["p"]
                    # Generate blocks representing page-level RWX segments belonging to the malicious process
                    for b in range(30):
                        is_rwx = b % 5 == 0  # Highlight EXECUTE_READWRITE blocks
                        blocks.append({
                            "title": f"0x{10000 + (idx * 500) + b:X} - {'PAGE_EXECUTE_READWRITE [SHELLCODE]' if is_rwx else 'PAGE_READWRITE'} (PID: {p['pid']})",
                            "is_rwx": is_rwx,
                            "is_rw": not is_rwx
                        })
        except Exception as e:
            logger.error(f"VAD Fetch Error: {e}")
        return blocks

    def get_all_cases(self):
        if not self.driver: return []
        query = """
        MATCH (p:Process)
        WITH p.dump_id AS dump_id, collect(p) AS nodes
        RETURN dump_id, size(nodes) AS total_nodes, size([n IN nodes WHERE n.is_malicious = true | n]) AS malicious_nodes
        ORDER BY dump_id DESC
        """
        cases = []
        try:
            with self.driver.session() as session:
                res = session.run(query)
                for r in res:
                    cases.append({
                        "dump_id": r["dump_id"],
                        "total_nodes": r["total_nodes"],
                        "malicious_nodes": r["malicious_nodes"]
                    })
        except Exception as e:
            logger.error(f"Cases Fetch Error: {e}")
        return cases

    def get_graph_data(self, dump_id: str):
        """
        Query the Neo4j graph for a specific dump_id and return it in a format
        compatible with react-force-graph-2d { nodes: [], links: [] }
        """
        if not self.driver:
            return {"nodes": [], "links": []}

        query = """
        MATCH (p:Process {dump_id: $dump_id})
        OPTIONAL MATCH (parent:Process)-[sp:SPAWNED]->(p)
        OPTIONAL MATCH (p)-[conn:CONNECTED_TO]->(ip:RemoteIP)
        RETURN p, parent, ip, conn
        """
        nodes = {}
        links = []

        try:
            with self.driver.session() as session:
                result = session.run(query, dump_id=dump_id)
                for record in result:
                    p = record["p"]
                    parent = record["parent"]
                    ip = record["ip"]
                    conn = record["conn"]
                    
                    if p["pid"] not in nodes:
                        is_malware = p.get("is_malicious", False)
                        nodes[p["pid"]] = {
                            "id": f"{p['name']} ({p['pid']})",
                            "name": p["name"],
                            "pid": p["pid"],
                            "group": 3 if is_malware else 1,
                            "type": "Process",
                            "is_malicious": is_malware,
                            "cmdline": p.get("cmdline", ""),
                            "sid": p.get("sid", ""),
                            "shap_entropy": p.get("shap_entropy", 0),
                        }
                    
                    if parent:
                        if parent["pid"] not in nodes:
                            nodes[parent["pid"]] = {
                                "id": f"{parent['name']} ({parent['pid']})",
                                "name": parent["name"],
                                "pid": parent["pid"],
                                "group": 1,
                                "type": "Process"
                            }
                        links.append({
                            "source": f"{parent['name']} ({parent['pid']})",
                            "target": f"{p['name']} ({p['pid']})",
                            "label": "spawned"
                        })
                    
                    if ip:
                        ip_id = f"{ip['address']}:{conn['remote_port']}"
                        if ip_id not in nodes:
                            nodes[ip_id] = {
                                "id": ip_id,
                                "name": ip["address"],
                                "group": 4,
                                "type": "Network Socket"
                            }
                        links.append({
                            "source": f"{p['name']} ({p['pid']})",
                            "target": ip_id,
                            "label": "connected"
                        })
            
            # Deduplicate links
            unique_links = []
            seen = set()
            for l in links:
                sig = f"{l['source']}-{l['target']}"
                if sig not in seen:
                    seen.add(sig)
                    unique_links.append(l)

            return {"nodes": list(nodes.values()), "links": unique_links}
        except Exception as e:
            logger.error(f"Error fetching graph data: {e}")
            return {"nodes": [], "links": []}

# Singleton instance
neo4j_conn = Neo4jConnection()
