"""Production Neo4j GraphStore adapter stub (Phase 2)."""

class Neo4jGraphStore:
    def __init__(self, uri: str, user: str, password: str):
        self.uri = uri
        self.user = user
        self.password = password
        raise NotImplementedError("Neo4j backend is scheduled for Phase 2; use SQLiteGraphStore.")
