import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Audit:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                request_id TEXT PRIMARY KEY, created_at TEXT NOT NULL,
                operation TEXT NOT NULL, mode TEXT NOT NULL, decision TEXT NOT NULL,
                status TEXT NOT NULL, document_count INTEGER NOT NULL,
                prompt_chars INTEGER NOT NULL, target_called INTEGER NOT NULL,
                latency_ms REAL NOT NULL)""")

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def record(self, request_id, operation, mode, decision, status, request, called, latency):
        # No prompt, documents, answer, model rationale, or keys are stored.
        with self.connect() as db:
            db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request_id, datetime.now(timezone.utc).isoformat(), operation, mode, decision,
                 status, len(request.documents), len(request.prompt), int(called), round(latency, 3)))

    def counts(self):
        with self.connect() as db:
            rows = db.execute("SELECT operation, decision, status, COUNT(*) FROM events GROUP BY operation, decision, status").fetchall()
        return [{"operation": r[0], "decision": r[1], "status": r[2], "count": r[3]} for r in rows]
