import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path
import networkx as nx

DB_PATH = Path("data/argus_ontology.db")


def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_ontology():
    """Creates the universal Ontology tables (objects & links)."""
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS objects (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,            -- e.g., CVE, Vendor, Product, Event, Location, Actor
                name TEXT NOT NULL,
                risk_score REAL DEFAULT 0.0,   -- 0.0 to 10.0
                source TEXT,                   -- e.g., CISA_KEV, USGS, OSIRIS, Manual
                properties TEXT DEFAULT '{}',  -- Flexible JSON payload
                updated_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS links (
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                rel_type TEXT NOT NULL,        -- e.g., AFFECTS, LOCATED_AT, EXPLOITS
                confidence REAL DEFAULT 1.0,
                properties TEXT DEFAULT '{}',
                created_at TEXT NOT NULL,
                PRIMARY KEY (source_id, target_id, rel_type),
                FOREIGN KEY (source_id) REFERENCES objects(id),
                FOREIGN KEY (target_id) REFERENCES objects(id)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_obj_type ON objects(type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_link_src ON links(source_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_link_tgt ON links(target_id)")


def upsert_object(
    obj_id: str,
    obj_type: str,
    name: str,
    source: str = "manual",
    risk_score: float = 0.0,
    properties: dict | None = None,
):
    """Inserts or updates an entity in the Ontology."""
    now = datetime.now(timezone.utc).isoformat()
    props_json = json.dumps(properties or {})
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO objects (id, type, name, risk_score, source, properties, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                risk_score = MAX(objects.risk_score, excluded.risk_score),
                properties = excluded.properties,
                updated_at = excluded.updated_at
        """, (obj_id, obj_type, name, risk_score, source, props_json, now))


def upsert_link(
    source_id: str,
    target_id: str,
    rel_type: str,
    confidence: float = 1.0,
    properties: dict | None = None,
):
    """Creates or updates a directed relationship between two entities."""
    now = datetime.now(timezone.utc).isoformat()
    props_json = json.dumps(properties or {})
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO links (source_id, target_id, rel_type, confidence, properties, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_id, target_id, rel_type) DO UPDATE SET
                confidence = MAX(links.confidence, excluded.confidence),
                properties = excluded.properties
        """, (source_id, target_id, rel_type, confidence, props_json, now))


def get_object(obj_id: str) -> dict | None:
    """Fetches a single entity and its decoded JSON properties."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM objects WHERE id = ?", (obj_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["properties"] = json.loads(d["properties"])
        return d


def build_graph() -> nx.MultiDiGraph:
    """Builds a live NetworkX graph from SQLite for Link Analysis & pivoting."""
    G = nx.MultiDiGraph()
    with get_conn() as conn:
        for row in conn.execute("SELECT * FROM objects"):
            G.add_node(
                row["id"],
                type=row["type"],
                name=row["name"],
                risk_score=row["risk_score"],
                source=row["source"],
                **json.loads(row["properties"]),
            )
        for row in conn.execute("SELECT * FROM links"):
            G.add_edge(
                row["source_id"],
                row["target_id"],
                key=row["rel_type"],
                rel_type=row["rel_type"],
                confidence=row["confidence"],
                **json.loads(row["properties"]),
            )
    return G
