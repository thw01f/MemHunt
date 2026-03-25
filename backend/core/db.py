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

    def insert_process(self, dump_id, pid, ppid, name):
        """
        Merge a Process node and link it to its Parent Process.
        """
        if not self.driver:
            return

        query = """
        MERGE (dump:MemoryDump {id: $dump_id})
        MERGE (p:Process {pid: $pid, dump_id: $dump_id})
          ON CREATE SET p.name = $name
        MERGE (dump)-[:CONTAINS]->(p)
        
        // Link to parent if PPID is valid (ignoring 0/System)
        WITH p
        WHERE $ppid > 0
        MERGE (parent:Process {pid: $ppid, dump_id: $dump_id})
        MERGE (parent)-[:SPAWNED]->(p)
        """
        try:
            with self.driver.session() as session:
                session.run(query, dump_id=dump_id, pid=pid, ppid=ppid, name=name)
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

# Singleton instance
neo4j_conn = Neo4jConnection()
