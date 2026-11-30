"""
Enterprise SQLite Forensic Telemetry Store.
Persists all real honeypot attack events with indexed querying, live aggregation,
and CSV/JSON forensic export. Contains zero synthetic or placeholder data.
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
                    severity TEXT NOT NULL,
                    threat_score INTEGER NOT NULL,
                    mitre_id TEXT NOT NULL,
                    command TEXT,
                    http_path TEXT,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ts ON attack_events(timestamp DESC);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip ON attack_events(src_ip);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_type ON attack_events(attack_type);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_severity ON attack_events(severity);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_honeypot ON attack_events(honeypot);")
            conn.commit()

    def insert_event(self, event: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO attack_events (
                    id, timestamp, src_ip, region_label, provider,
                    honeypot, protocol, attack_type, severity, threat_score,
                    mitre_id, command, http_path, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    event["detection"]["severity"],
                    int(event["detection"]["threat_score"]),
                    event["detection"]["mitre_id"],
                    event["telemetry"].get("command") or "",
                    event["telemetry"].get("http_path") or "",
                    json.dumps(event),
                ),
            )
            conn.commit()

    def query_events(
        self,
        limit: int = 60,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        honeypot: Optional[str] = None,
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
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(src_ip LIKE ? OR region_label LIKE ? OR command LIKE ? OR http_path LIKE ? OR mitre_id LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT payload_json FROM attack_events {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(min(max(limit, 1), 500))

        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_stats(self, target: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM attack_events").fetchone()[0]
            unique_ips = conn.execute(
                "SELECT COUNT(DISTINCT src_ip) FROM attack_events"
            ).fetchone()[0]
            critical_count = conn.execute(
                "SELECT COUNT(*) FROM attack_events WHERE severity = 'critical'"
            ).fetchone()[0]

            by_type = {
                row[0]: row[1]
                for row in conn.execute(
                    "SELECT attack_type, COUNT(*) FROM attack_events GROUP BY attack_type ORDER BY COUNT(*) DESC"
                ).fetchall()
            }
            by_honeypot = {
                row[0]: row[1]
                for row in conn.execute(
                    "SELECT honeypot, COUNT(*) FROM attack_events GROUP BY honeypot ORDER BY COUNT(*) DESC"
                ).fetchall()
            }
            top_regions = [
                {"region": row[0], "count": row[1]}
                for row in conn.execute(
                    "SELECT region_label, COUNT(*) FROM attack_events GROUP BY region_label ORDER BY COUNT(*) DESC LIMIT 6"
                ).fetchall()
            ]

        return {
            "total_events": total,
            "unique_attackers": unique_ips,
            "critical_threats": critical_count,
            "by_attack_type": by_type,
            "by_honeypot": by_honeypot,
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
                "requests_per_sec",
                "http_path",
                "command",
                "user_agent",
                "behavior_signature",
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
                    ev["telemetry"].get("requests_per_sec", ""),
                    ev["telemetry"].get("http_path", ""),
                    ev["telemetry"].get("command", ""),
                    ev["telemetry"].get("user_agent", ""),
                    ev["detection"]["behavior_signature"],
                ]
            )
        return buf.getvalue()

    def clear_all(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM attack_events")
            conn.commit()
            return cur.rowcount
