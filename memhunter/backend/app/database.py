from neo4j import GraphDatabase
import os

class Neo4jConnection:
    def __init__(self):
        self.driver = None

    def connect(self):
        uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
        user = os.getenv("NEO4J_USER", "neo4j")
        password = os.getenv("NEO4J_PASSWORD", "password")
        
        try:
            self.driver = GraphDatabase.driver(uri, auth=(user, password))
            # Verify connection
            self.driver.verify_connectivity()
            print(f"[*] Connected to Neo4j at {uri}")
        except Exception as e:
            print(f"[!] Failed to connect to Neo4j: {e}")
            self.driver = None

    def close(self):
        if self.driver:
            self.driver.close()

db = Neo4jConnection()
