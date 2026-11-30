"""
Enterprise SQLite Forensic Telemetry & Logging Store.
Persists all real honeypot events with indexed querying, dynamic sensor KPI
aggregation, malicious log filtering, and CSV/JSON export. Zero hardcoded data.
"""
from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterator, Optional


class ThreatStore:
    def __init__(self, db_path: str = "sentinel_telemetry.db") -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attack_events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    region_label TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    honeypot TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    display_label TEXT NOT NULL DEFAULT '',
                    color TEXT NOT NULL DEFAULT '#2563eb',
                    severity TEXT NOT NULL,
                    threat_score INTEGER NOT NULL,
                    mitre_id TEXT NOT NULL,
                    is_malicious_log INTEGER NOT NULL DEFAULT 0,
                    raw_log TEXT NOT NULL DEFAULT '',
                    command TEXT,
                    http_path TEXT,
                    payload_json TEXT NOT NULL
                )
                """
            )
            # Safe schema migration for existing DBs
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(attack_events)").fetchall()
            }
            migrations = [
                ("display_label", "TEXT NOT NULL DEFAULT ''"),
                ("color", "TEXT NOT NULL DEFAULT '#2563eb'"),
                ("is_malicious_log", "INTEGER NOT NULL DEFAULT 0"),
                ("raw_log", "TEXT NOT NULL DEFAULT ''"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE attack_events ADD COLUMN {col_name} {col_def};")

            conn.execute("CREATE INDEX IF NOT EXISTS idx_ts ON attack_events(timestamp DESC);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip ON attack_events(src_ip);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_type ON attack_events(attack_type);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_severity ON attack_events(severity);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_honeypot ON attack_events(honeypot);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_malicious ON attack_events(is_malicious_log);")

    def insert_event(self, event: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO attack_events (
                    id, timestamp, src_ip, region_label, provider,
                    honeypot, protocol, attack_type, display_label, color,
                    severity, threat_score, mitre_id, is_malicious_log, raw_log,
                    command, http_path, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    event["timestamp"],
                    event["source"]["ip"],
                    event["source"]["region_label"],
                    event["source"]["provider"],
                    event["honeypot"],
                    event["protocol"],
                    event["detection"]["attack_type"],
                    event["detection"]["display_label"],
                    event["detection"]["color"],
                    event["detection"]["severity"],
                    int(event["detection"]["threat_score"]),
                    event["detection"]["mitre_id"],
                    1 if event["logging"]["is_malicious"] else 0,
                    event["logging"]["raw_log"],
                    event["telemetry"].get("command") or "",
                    event["telemetry"].get("http_path") or "",
                    json.dumps(event),
                ),
            )

    def query_events(
        self,
        limit: int = 80,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        honeypot: Optional[str] = None,
        malicious_only: bool = False,
        search: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if attack_type:
            clauses.append("attack_type = ?")
            params.append(attack_type.upper())
        if honeypot:
            clauses.append("LOWER(honeypot) = ?")
            params.append(honeypot.lower())
        if malicious_only:
            clauses.append("is_malicious_log = 1")
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(src_ip LIKE ? OR region_label LIKE ? OR command LIKE ? OR http_path LIKE ? OR mitre_id LIKE ? OR raw_log LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT payload_json FROM attack_events {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(min(max(limit, 1), 500))

        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_stats(self, target: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(DISTINCT src_ip) AS unique_ips,
                    SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
                    SUM(CASE WHEN is_malicious_log = 1 THEN 1 ELSE 0 END) AS malicious_logs,
                    COALESCE(AVG(threat_score), 0) AS avg_score
                FROM attack_events
                """
            ).fetchone()

            total = int(row["total"] or 0)
            unique_ips = int(row["unique_ips"] or 0)
            critical_count = int(row["critical_count"] or 0)
            malicious_logs = int(row["malicious_logs"] or 0)
            avg_score = round(float(row["avg_score"] or 0.0), 1)

            # Dynamic attack behavior breakdown (no hardcoded labels in UI)
            attack_breakdown = [
                {
                    "attack_type": r["attack_type"],
                    "label": r["display_label"] or r["attack_type"],
                    "color": r["color"] or "#2563eb",
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    """
                    SELECT attack_type,
                           MAX(display_label) AS display_label,
                           MAX(color) AS color,
                           COUNT(*) AS cnt
                    FROM attack_events
                    GROUP BY attack_type
                    ORDER BY cnt DESC
                    """
                ).fetchall()
            ]

            # Dynamic honeypot sensor telemetry (T-Pot, Cowrie, CandyJar, or any live sensor)
            sensors = [
                {
                    "name": r["honeypot"],
                    "total_events": int(r["total_events"]),
                    "critical_events": int(r["critical_events"] or 0),
                    "malicious_logs": int(r["malicious_logs"] or 0),
                    "last_seen": r["last_seen"],
                    "protocols": sorted(set((r["protocols"] or "").split(","))) if r["protocols"] else [],
                }
                for r in conn.execute(
                    """
                    SELECT honeypot,
                           COUNT(*) AS total_events,
                           SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_events,
                           SUM(CASE WHEN is_malicious_log = 1 THEN 1 ELSE 0 END) AS malicious_logs,
                           MAX(timestamp) AS last_seen,
                           GROUP_CONCAT(DISTINCT protocol) AS protocols
                    FROM attack_events
                    GROUP BY honeypot
                    ORDER BY total_events DESC
                    """
                ).fetchall()
            ]

            top_regions = [
                {"region": r["region_label"], "count": int(r["cnt"])}
                for r in conn.execute(
                    """
                    SELECT region_label, COUNT(*) AS cnt
                    FROM attack_events
                    GROUP BY region_label
                    ORDER BY cnt DESC
                    LIMIT 6
                    """
                ).fetchall()
            ]

        return {
            "total_events": total,
            "unique_attackers": unique_ips,
            "critical_threats": critical_count,
            "malicious_logs": malicious_logs,
            "avg_threat_score": avg_score,
            "active_sensors": len(sensors),
            "attack_breakdown": attack_breakdown,
            "sensors": sensors,
            "top_regions": top_regions,
            "target": target,
        }

    def export_csv(self, limit: int = 2000) -> str:
        events = self.query_events(limit=limit)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "src_ip",
                "region",
                "provider",
                "vm_name",
                "honeypot",
                "protocol",
                "attack_type",
                "severity",
                "threat_score",
                "mitre_id",
                "is_malicious_log",
                "intent_summary",
                "damage_assessment",
                "raw_log",
            ]
        )
        for ev in events:
            writer.writerow(
                [
                    ev["id"],
                    ev["timestamp"],
                    ev["source"]["ip"],
                    ev["source"]["region_label"],
                    ev["source"]["provider"],
                    ev["source"]["vm_name"],
                    ev["honeypot"],
                    ev["protocol"],
                    ev["detection"]["attack_type"],
                    ev["detection"]["severity"],
                    ev["detection"]["threat_score"],
                    ev["detection"]["mitre_id"],
                    ev["logging"]["is_malicious"],
                    ev["detection"]["intent_summary"],
                    " | ".join(ev["detection"].get("damage_assessment", [])),
                    ev["logging"]["raw_log"],
                ]
            )
        return buf.getvalue()

    def clear_all(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM attack_events")
            return cur.rowcount
