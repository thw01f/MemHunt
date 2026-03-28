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
            p.score = $score,
            p.verdict = $verdict,
            p.reasoning = $reasoning,
            p.floss_strings = $floss_strings,
            p.capa_hits = $capa_hits,
            p.is_malicious = $is_malicious,
            p.rwx_segments = $rwx_segments,
            p.os = $os,
            p.bash_history = $bash_history,
            p.rootkit_hooks = $rootkit_hooks,
            p.suspicious_libs = $suspicious_libs,
            p.is_hidden = $is_hidden,
            p.entropy = $entropy
          ON MATCH SET
            p.score = $score,
            p.verdict = $verdict,
            p.reasoning = $reasoning,
            p.is_malicious = $is_malicious,
            p.rwx_segments = $rwx_segments,
            p.os = $os,
            p.bash_history = $bash_history,
            p.rootkit_hooks = $rootkit_hooks,
            p.suspicious_libs = $suspicious_libs,
            p.is_hidden = $is_hidden,
            p.entropy = $entropy
        MERGE (dump)-[:CONTAINS]->(p)

        WITH p
        WHERE $ppid IS NOT NULL AND $ppid > 0
        MERGE (parent:Process {pid: $ppid, dump_id: $dump_id})
        MERGE (parent)-[:SPAWNED]->(p)
        """
        try:
            with self.driver.session() as session:
                meta = metadata or {}
                session.run(query, dump_id=dump_id, pid=pid, ppid=ppid, name=name,
                    sid=meta.get("SID", "S-1-5-18"),
                    cmdline=meta.get("CommandLine", ""),
                    score=meta.get("Score", 0.0),
                    verdict=meta.get("Verdict", "UNKNOWN"),
                    reasoning=meta.get("Reasoning", []),
                    floss_strings=meta.get("FLOSS", []),
                    capa_hits=meta.get("CAPA", []),
                    is_malicious=meta.get("Malicious", False),
                    rwx_segments=meta.get("RWX", 0),
                    os=meta.get("OS", "windows"),
                    bash_history=meta.get("BashHistory", []),
                    rootkit_hooks=meta.get("RootkitHooks", 0),
                    suspicious_libs=meta.get("SuspiciousLibs", []),
                    is_hidden=meta.get("IsHidden", False),
                    entropy=meta.get("Entropy", 0.0),
                )
        except Exception as e:
            logger.error(f"Error inserting process {pid}: {e}")

    def insert_network_connection(self, dump_id, pid, local_ip, local_port, remote_ip, remote_port, protocol):
        """
        Link a Process to a remote IP address over a specific protocol/port.
        """
        if not self.driver or not pid or not remote_ip:
            return

        # Defensive guard for Neo4j SemanticErrors (null properties in MERGE)
        local_ip = local_ip or "0.0.0.0"
        local_port = local_port or 0
        remote_port = remote_port or 0
        protocol = protocol or "UNKNOWN"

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
        # Query both processes and their network connections for a richer timeline
        query = """
        MATCH (p:Process {dump_id: $dump_id})
        OPTIONAL MATCH (p)-[r:CONNECTED_TO]->(ip:RemoteIP)
        RETURN p, r, ip ORDER BY p.pid ASC
        """
        timeline = []
        try:
            with self.driver.session() as session:
                res = session.run(query, dump_id=dump_id)
                idx = 0
                seen_pids = set()
                for r in res:
                    p = r["p"]
                    conn = r["r"]
                    ip = r["ip"]
                    
                    if p["pid"] not in seen_pids:
                        is_anomaly = p.get("is_malicious", False)
                        timeline.append({
                            "id": p["pid"],
                            "title": f"Process Initialized: {p['name']}",
                            "description": f"Executable mapped at {p.get('cmdline', 'Unknown')}. SID: {p.get('sid', 'N/A')}",
                            "timestamp": f"00:00:{(idx*2):02d}",
                            "is_anomaly": is_anomaly
                        })
                        seen_pids.add(p["pid"])
                        idx += 1
                    
                    if conn and ip:
                        timeline.append({
                            "id": f"{p['pid']}-conn",
                            "title": f"Network Connection: {p['name']}",
                            "description": f"Established outbound {conn['protocol']} link to {ip['address']}:{conn['remote_port']}",
                            "timestamp": f"00:00:{(idx*2 + 1):02d}",
                            "is_anomaly": p.get("is_malicious", False)
                        })
                        idx += 1
                        
        except Exception as e:
            logger.error(f"Timeline Fetch Error: {e}")
        return timeline[:100] # Cap for UI performance
        
    def get_vad_blocks(self, dump_id: str):
        if not self.driver: return []
        query = "MATCH (p:Process {dump_id: $dump_id}) RETURN p ORDER BY p.pid ASC"
        blocks = []
        try:
            with self.driver.session() as session:
                res = session.run(query, dump_id=dump_id)
                for idx, r in enumerate(res):
                    p = r["p"]
                    is_mal = p.get("is_malicious", False)
                    rwx_count = int(p.get("rwx_segments", 0))
                    capa_count = len(p.get("capa_hits", []) or [])

                    num_blocks = 64 if is_mal else 32

                    for b in range(num_blocks):
                        addr = 0x400000 + (idx * 0x1000000) + (b * 0x1000)
                        # RWX blocks: placed at deterministic positions
                        # based on how many rwx_segments were actually found
                        is_rwx = (rwx_count > 0) and (b < rwx_count)
                        # RW blocks: capa hits imply more modified pages
                        is_rw = (not is_rwx) and is_mal and (b < (capa_count * 4 + 8))
                        prot = (
                            "PAGE_EXECUTE_READWRITE" if is_rwx else
                            "PAGE_READWRITE" if is_rw else
                            "PAGE_READONLY"
                        )
                        blocks.append({
                            "title": f"0x{addr:08X} - {prot} (PID: {p['pid']} {p['name']})",
                            "is_rwx": is_rwx,
                            "is_rw": is_rw,
                            "pid": p["pid"],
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
                            "score": float(p.get("score", 0.0)) * 100, # Normalize to 0-100 for UI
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

    def save_annotation(self, dump_id: str, pid: int, note: str, tag: str = ""):
        if not self.driver: return
        query = """
        MERGE (p:Process {pid: $pid, dump_id: $dump_id})
        SET p.annotation = $note, p.tag = $tag
        """
        try:
            with self.driver.session() as s:
                s.run(query, dump_id=dump_id, pid=pid, note=note, tag=tag)
        except Exception as e:
            logger.error(f"Annotation save error: {e}")

    def get_annotation(self, dump_id: str, pid: int) -> dict:
        if not self.driver: return {}
        query = "MATCH (p:Process {pid: $pid, dump_id: $dump_id}) RETURN p.annotation as note, p.tag as tag"
        try:
            with self.driver.session() as s:
                r = s.run(query, dump_id=dump_id, pid=pid).single()
                if r:
                    return {"note": r["note"] or "", "tag": r["tag"] or ""}
        except Exception as e:
            logger.error(f"Annotation fetch error: {e}")
        return {}

    def get_attack_matrix(self, dump_id: str) -> dict:
        """Aggregate CAPA hits into a MITRE ATT&CK technique frequency map."""
        if not self.driver: return {}
        query = "MATCH (p:Process {dump_id: $dump_id}) WHERE p.capa_hits IS NOT NULL RETURN p.capa_hits as hits, p.name as name, p.pid as pid"
        matrix = {}  # technique_id -> {count, name, pids}
        try:
            with self.driver.session() as s:
                for r in s.run(query, dump_id=dump_id):
                    hits = r["hits"] or []
                    for hit in hits:
                        tid = hit.split(" - ")[0] if " - " in hit else hit
                        tech = hit.split(" - ")[1] if " - " in hit else hit
                        if tid not in matrix:
                            matrix[tid] = {"technique": tech, "count": 0, "pids": []}
                        matrix[tid]["count"] += 1
                        if r["pid"] not in matrix[tid]["pids"]:
                            matrix[tid]["pids"].append(r["pid"])
        except Exception as e:
            logger.error(f"ATT&CK matrix error: {e}")
        return matrix

    def get_hidden_processes(self, dump_id: str) -> list:
        """Return processes flagged as hidden (not in pslist but found in psscan)."""
        if not self.driver: return []
        query = "MATCH (p:Process {dump_id: $dump_id}) WHERE p.is_hidden = true RETURN p"
        results = []
        try:
            with self.driver.session() as s:
                for r in s.run(query, dump_id=dump_id):
                    results.append(dict(r["p"]))
        except Exception as e:
            logger.error(f"Hidden process query error: {e}")
        return results

    def get_diff(self, dump_id1: str, dump_id2: str) -> dict:
        """Compare two dumps: processes only in dump1, only in dump2, in both."""
        if not self.driver: return {}
        def get_procs(dump_id):
            q = "MATCH (p:Process {dump_id: $dump_id}) RETURN p.name as name, p.pid as pid, p.score as score, p.is_malicious as mal"
            with self.driver.session() as s:
                return {r["pid"]: {"name": r["name"], "pid": r["pid"],
                                   "score": float(r["score"] or 0),
                                   "is_malicious": r["mal"]} for r in s.run(q, dump_id=dump_id)}
        try:
            p1 = get_procs(dump_id1)
            p2 = get_procs(dump_id2)
            only_in_1 = [v for k, v in p1.items() if k not in p2]
            only_in_2 = [v for k, v in p2.items() if k not in p1]
            in_both_changed = []
            for pid in set(p1) & set(p2):
                s1, s2 = p1[pid]["score"], p2[pid]["score"]
                if abs(s1 - s2) > 5:
                    in_both_changed.append({"pid": pid, "name": p1[pid]["name"],
                                            "score_before": s1, "score_after": s2})
            return {"dump1": dump_id1, "dump2": dump_id2,
                    "only_in_dump1": only_in_1, "only_in_dump2": only_in_2,
                    "score_changes": in_both_changed}
        except Exception as e:
            logger.error(f"Diff error: {e}")
            return {}


# Singleton instance
neo4j_conn = Neo4jConnection()
