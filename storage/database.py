"""
SQLite Database Initialization and Connection Management for LifeShield.
"""
import sys
import sqlite3
import json
from pathlib import Path

# Ensure project root is in sys.path when script is executed directly
sys.path.insert(0, str(Path(__file__).parent.parent))

from configs.loader import get_config


def get_db_path() -> Path:
    cfg = get_config()
    db_path = Path(cfg["storage"]["db_path"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return db_path


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(get_db_path()))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Creates the events and detections tables if they do not exist."""
    with get_connection() as conn:
        cursor = conn.cursor()
        
        # Events table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                correlation_id TEXT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                user TEXT,
                device TEXT,
                process TEXT,
                data TEXT NOT NULL,
                metadata TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_correlation_id ON events(correlation_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)")

        # Detections table (Module 7 / Week 4)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS detections (
                detection_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                model_name TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                is_threat INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                details TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_detections_event_id ON detections(event_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity)")

        # Correlated Incidents table (Weeks 9-10)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                correlation_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                max_risk_score REAL NOT NULL,
                event_count INTEGER NOT NULL,
                event_types TEXT NOT NULL,
                entities TEXT NOT NULL,
                stages TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                graph_json TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)")

        # Risk Assessments table (Week 11)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS risk_assessments (
                correlation_id TEXT PRIMARY KEY,
                composite_score REAL NOT NULL,
                severity TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                ml_component REAL NOT NULL,
                severity_component REAL NOT NULL,
                chain_component REAL NOT NULL,
                recency_component REAL NOT NULL,
                breakdown_json TEXT NOT NULL,
                evaluated_at TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_score ON risk_assessments(composite_score)")

        # Enforcement Decisions table (Week 12)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS decisions (
                decision_id TEXT PRIMARY KEY,
                correlation_id TEXT,
                event_id TEXT,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL,
                notified INTEGER NOT NULL DEFAULT 0,
                quarantined INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                details_json TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_decisions_action ON decisions(action)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_decisions_timestamp ON decisions(timestamp)")

        # Quarantined Files table (Week 12)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS quarantine (
                quarantine_id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT,
                reason TEXT NOT NULL,
                correlation_id TEXT,
                status TEXT NOT NULL DEFAULT 'QUARANTINED',
                quarantined_at TEXT NOT NULL
            )
        """)

        # Plain-English LLM Explanations table (Week 13)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS explanations (
                correlation_id TEXT PRIMARY KEY,
                explanation TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                generated_at TEXT NOT NULL
            )
        """)

        conn.commit()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at {get_db_path()}")
