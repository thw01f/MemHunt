from .database import db
import uuid
from datetime import datetime

class GraphStore:
    def save_scan(self, nodes, links, metadata):
        """
        Saves the analysis graph to Neo4j.
        - Creates a Scan node.
        - Merges Process and IP nodes.
        - Creates relationships.
        """
        if not db.driver:
            print("[!] No Neo4j connection, skipping save.")
            return None

        scan_id = str(uuid.uuid4())
        timestamp = datetime.now().isoformat()
        
        with db.driver.session() as session:
            # 1. Create Scan Node
            session.run(
                """
                CREATE (s:Scan {id: $scan_id, timestamp: $timestamp, total_procs: $procs})
                """,
                scan_id=scan_id, timestamp=timestamp, procs=metadata['total_processes']
            )

            # 2. Save Processes
            for node in nodes:
                if node['type'] == 'process':
                    session.run(
                        """
                        MATCH (s:Scan {id: $scan_id})
                        MERGE (p:Process {pid: $pid, name: $name})
                        ON CREATE SET p.anomaly_score = $score
                        ON MATCH SET p.anomaly_score = $score
                        MERGE (s)-[:INCLUDES]->(p)
                        """,
                        scan_id=scan_id, 
                        pid=node['details'].split(",")[0].split(":")[1].strip(), # Extract PID loosely
                        name=node['name'],
                        score=node['anomaly_score']
                    )
                elif node['type'] == 'network':
                    session.run(
                        """
                        MATCH (s:Scan {id: $scan_id})
                        MERGE (ip:IP {address: $address})
                        MERGE (s)-[:INCLUDES]->(ip)
                        """,
                        scan_id=scan_id,
                        address=node['name']
                    )

            # 3. Save Relationships
            for link in links:
                # Reconstruct PIDs/IPs from IDs (p_123, ip_1.2.3.4)
                src_val = link['source'].split("_", 1)[1]
                dst_val = link['target'].split("_", 1)[1]
                
                if link['type'] == 'creates':
                    session.run(
                        """
                        MATCH (p1:Process {pid: $src_pid})
                        MATCH (p2:Process {pid: $dst_pid})
                        MERGE (p1)-[:CREATES]->(p2)
                        """,
                        src_pid=src_val, dst_pid=dst_val
                    )
                elif link['type'] == 'connects':
                    session.run(
                        """
                        MATCH (p:Process {pid: $src_pid})
                        MATCH (ip:IP {address: $dst_ip})
                        MERGE (p)-[:CONNECTS_TO]->(ip)
                        """,
                        src_pid=src_val, dst_ip=dst_val
                    )
                    
                    
        return scan_id

    def get_recent_scans(self, limit=10):
        """
        Retrieves a list of recent scans.
        """
        if not db.driver:
            return []
            
        with db.driver.session() as session:
            result = session.run(
                """
                MATCH (s:Scan)
                RETURN s.id AS id, s.timestamp AS timestamp, s.total_procs AS procs
                ORDER BY s.timestamp DESC
                LIMIT $limit
                """,
                limit=limit
            )
            return [dict(record) for record in result]

    def get_scan_graph(self, scan_id):
        """
        Reconstructs the graph for a specific scan.
        """
        if not db.driver:
            return None
            
        nodes = []
        links = []
        
        with db.driver.session() as session:
            # Fetch nodes
            result = session.run(
                """
                MATCH (s:Scan {id: $scan_id})-[:INCLUDES]->(n)
                RETURN labels(n) as labels, properties(n) as props
                """,
                scan_id=scan_id
            )
            
            for record in result:
                props = record['props']
                labels = record['labels']
                
                if 'Process' in labels:
                    nodes.append({
                        "id": f"p_{props['pid']}",
                        "name": props['name'],
                        "type": "process",
                        "val": 5,
                        "anomaly_score": props.get('anomaly_score', 0.0),
                        "details": f"PID: {props['pid']}"
                    })
                elif 'IP' in labels:
                    nodes.append({
                        "id": f"ip_{props['address']}",
                        "name": props['address'],
                        "type": "network",
                        "val": 3,
                        "anomaly_score": 0.0,
                        "details": f"IP: {props['address']}"
                    })

            # Fetch relationships
            # Creates
            res_creates = session.run(
                """
                MATCH (s:Scan {id: $scan_id})-[:INCLUDES]->(p1:Process)-[r:CREATES]->(p2:Process)
                WHERE (s)-[:INCLUDES]->(p2)
                RETURN p1.pid as src, p2.pid as dst
                """,
                scan_id=scan_id
            )
            for r in res_creates:
                links.append({"source": f"p_{r['src']}", "target": f"p_{r['dst']}", "type": "creates"})

            # Connects
            res_connects = session.run(
                """
                MATCH (s:Scan {id: $scan_id})-[:INCLUDES]->(p:Process)-[r:CONNECTS_TO]->(ip:IP)
                WHERE (s)-[:INCLUDES]->(ip)
                RETURN p.pid as src, ip.address as dst
                """,
                scan_id=scan_id
            )
            for r in res_connects:
                links.append({"source": f"p_{r['src']}", "target": f"ip_{r['dst']}", "type": "connects"})
                
        return {"nodes": nodes, "links": links}

