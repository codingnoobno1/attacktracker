"""
Sentinel-Map Enterprise Backend (FastAPI + WebSockets + SQLite Forensic Store).
100% real-telemetry architecture: ingests live events from Cowrie, CandyJar,
T-Pot, Suricata, and multi-region Azure Terraform runners. Zero synthetic data
and zero hardcoded sensor lists.
"""
from __future__ import annotations

import logging
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from detector import BehaviorDetector
from geoip import DEFAULT_HONEYPOT_LOCATION, GeoIPResolver
from storage import ThreatStore

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinel-map")

API_KEY = os.getenv("SENTINEL_API_KEY", "").strip()
DB_PATH = os.getenv("SENTINEL_DB_PATH", "data/sentinel_telemetry.db")
CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    if o.strip()
]

HONEYPOT_TARGET = {
    **DEFAULT_HONEYPOT_LOCATION,
    "name": os.getenv("HONEYPOT_NAME", DEFAULT_HONEYPOT_LOCATION["name"]),
    "city": os.getenv("HONEYPOT_CITY", DEFAULT_HONEYPOT_LOCATION["city"]),
    "country": os.getenv("HONEYPOT_COUNTRY", DEFAULT_HONEYPOT_LOCATION["country"]),
    "lat": float(os.getenv("HONEYPOT_LAT", str(DEFAULT_HONEYPOT_LOCATION["lat"]))),
    "lon": float(os.getenv("HONEYPOT_LON", str(DEFAULT_HONEYPOT_LOCATION["lon"]))),
    "ip": os.getenv("HONEYPOT_IP", DEFAULT_HONEYPOT_LOCATION["ip"]),
}

store = ThreatStore(db_path=DB_PATH)
detector = BehaviorDetector()
geoip = GeoIPResolver()


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                dead.append(connection)
        for conn in dead:
            self.disconnect(conn)


manager = ConnectionManager()


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("Sentinel-Map Enterprise Telemetry Engine started (db=%s)", DB_PATH)
    yield
    logger.info("Sentinel-Map Enterprise Telemetry Engine shutting down")


app = FastAPI(
    title="Sentinel-Map Enterprise Threat Telemetry API",
    version="2.1.0",
    description="Real-time honeypot telemetry ingestion, kill-chain intent & damage analysis, and SIEM logging.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS if CORS_ORIGINS else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def verify_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")


class IngestEventRequest(BaseModel):
    src_ip: str = Field(..., min_length=3, max_length=64)
    honeypot: str = Field(default="CandyJar", max_length=64)
    protocol: str = Field(default="HTTP", max_length=16)
    azure_region: Optional[str] = Field(default=None, max_length=64)
    vm_name: Optional[str] = Field(default=None, max_length=128)
    tool_hint: Optional[str] = Field(default=None, max_length=64)
    user_agent: Optional[str] = Field(default=None, max_length=512)
    http_path: Optional[str] = Field(default=None, max_length=1024)
    command: Optional[str] = Field(default=None, max_length=2048)
    raw_log: Optional[str] = Field(default=None, max_length=4096)
    requests_per_sec: Optional[float] = Field(default=None, ge=0.0, le=100000.0)


class BatchIngestRequest(BaseModel):
    events: list[IngestEventRequest] = Field(..., min_length=1, max_length=200)


def build_siem_log_line(
    timestamp: str,
    honeypot: str,
    protocol: str,
    src_ip: str,
    region_label: str,
    detection_type: str,
    mitre_id: str,
    raw: dict[str, Any],
) -> str:
    if raw.get("raw_log"):
        return str(raw["raw_log"]).strip()
    parts = [
        f"[{timestamp}]",
        f"sensor={honeypot}",
        f"proto={protocol.upper()}",
        f"src={src_ip}",
        f"region=\"{region_label}\"",
        f"classification={detection_type}",
        f"mitre={mitre_id}",
    ]
    if raw.get("http_path"):
        parts.append(f"path=\"{raw['http_path']}\"")
    if raw.get("user_agent"):
        parts.append(f"ua=\"{raw['user_agent'][:80]}\"")
    if raw.get("command"):
        parts.append(f"cmd=\"{raw['command'][:160]}\"")
    if raw.get("requests_per_sec"):
        parts.append(f"rps={raw['requests_per_sec']}")
    return " ".join(parts)


async def process_and_broadcast(raw: dict[str, Any]) -> dict[str, Any]:
    src_ip = raw["src_ip"].strip()
    timestamp = datetime.now(timezone.utc).isoformat()
    honeypot = raw.get("honeypot", "CandyJar").strip() or "CandyJar"
    protocol = (raw.get("protocol", "HTTP").strip() or "HTTP").upper()

    loc = await geoip.resolve(src_ip, azure_region=raw.get("azure_region"))
    detection = detector.classify(
        src_ip=src_ip,
        honeypot=honeypot,
        protocol=protocol,
        tool_hint=raw.get("tool_hint"),
        user_agent=raw.get("user_agent"),
        command=raw.get("command"),
        http_path=raw.get("http_path"),
        requests_per_sec=raw.get("requests_per_sec"),
    )

    raw_log_line = build_siem_log_line(
        timestamp=timestamp,
        honeypot=honeypot,
        protocol=protocol,
        src_ip=loc.ip,
        region_label=loc.region_label,
        detection_type=detection.attack_type,
        mitre_id=detection.mitre_id,
        raw=raw,
    )

    event = {
        "id": str(uuid.uuid4())[:12],
        "timestamp": timestamp,
        "source": {
            "ip": loc.ip,
            "lat": loc.lat,
            "lon": loc.lon,
            "city": loc.city,
            "country": loc.country,
            "country_code": loc.country_code,
            "provider": loc.provider,
            "region_label": loc.region_label,
            "asn": loc.asn,
            "vm_name": raw.get("vm_name") or f"host-{loc.ip.replace('.', '-')}",
        },
        "target": HONEYPOT_TARGET,
        "honeypot": honeypot,
        "protocol": protocol,
        "telemetry": {
            "user_agent": raw.get("user_agent") or "",
            "http_path": raw.get("http_path") or "",
            "command": raw.get("command") or "",
            "requests_per_sec": round(float(raw.get("requests_per_sec") or 1.0), 1),
        },
        "logging": {
            "raw_log": raw_log_line,
            "is_malicious": detection.is_malicious_log,
            "alert_level": "ALERT" if detection.is_malicious_log else "INFO",
            "indicators": detection.malicious_indicators,
        },
        "detection": {
            "attack_type": detection.attack_type,
            "display_label": detection.display_label,
            "action_banner": detection.action_banner,
            "severity": detection.severity,
            "threat_score": detection.threat_score,
            "mitre_id": detection.mitre_id,
            "mitre_tactic": detection.mitre_tactic,
            "behavior_signature": detection.behavior_signature,
            "color": detection.color,
            "intent_summary": detection.intent_summary,
            "damage_assessment": detection.damage_assessment,
            "recommended_mitigation": detection.recommended_mitigation,
            "kill_chain_steps": detection.kill_chain_steps,
        },
    }

    store.insert_event(event)
    stats = store.get_stats(HONEYPOT_TARGET)
    await manager.broadcast({"type": "attack_event", "event": event, "stats": stats})
    return event


@app.get("/api/health")
async def health() -> dict[str, Any]:
    stats = store.get_stats(HONEYPOT_TARGET)
    return {
        "status": "healthy",
        "service": "sentinel-map-enterprise",
        "version": "2.1.0",
        "ws_clients": len(manager.active_connections),
        "stored_events": stats["total_events"],
        "malicious_logs": stats["malicious_logs"],
        "active_sensors": stats["active_sensors"],
        "api_key_required": bool(API_KEY),
    }


@app.get("/api/snapshot")
async def snapshot(limit: int = Query(default=80, ge=1, le=200)) -> dict[str, Any]:
    return {
        "stats": store.get_stats(HONEYPOT_TARGET),
        "recent_events": store.query_events(limit=limit),
    }


@app.get("/api/events")
async def list_events(
    limit: int = Query(default=100, ge=1, le=500),
    severity: Optional[str] = Query(default=None),
    attack_type: Optional[str] = Query(default=None),
    honeypot: Optional[str] = Query(default=None),
    malicious_only: bool = Query(default=False),
    q: Optional[str] = Query(default=None),
) -> dict[str, Any]:
    events = store.query_events(
        limit=limit,
        severity=severity,
        attack_type=attack_type,
        honeypot=honeypot,
        malicious_only=malicious_only,
        search=q,
    )
    return {"count": len(events), "events": events}


@app.post("/api/ingest", dependencies=[Depends(verify_api_key)])
async def ingest_event(payload: IngestEventRequest) -> dict[str, Any]:
    event = await process_and_broadcast(payload.model_dump())
    return {"status": "ingested", "event": event}


@app.post("/api/ingest/batch", dependencies=[Depends(verify_api_key)])
async def ingest_batch(payload: BatchIngestRequest) -> dict[str, Any]:
    ingested_ids: list[str] = []
    for item in payload.events:
        ev = await process_and_broadcast(item.model_dump())
        ingested_ids.append(ev["id"])
    return {"status": "ingested", "count": len(ingested_ids), "event_ids": ingested_ids}


@app.get("/api/export/csv")
async def export_csv(limit: int = Query(default=2000, ge=1, le=10000)) -> PlainTextResponse:
    csv_body = store.export_csv(limit=limit)
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_forensic_export.csv"},
    )


@app.get("/api/export/json")
async def export_json(limit: int = Query(default=2000, ge=1, le=10000)) -> dict[str, Any]:
    return {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "stats": store.get_stats(HONEYPOT_TARGET),
        "events": store.query_events(limit=limit),
    }


@app.delete("/api/events", dependencies=[Depends(verify_api_key)])
async def clear_events() -> dict[str, Any]:
    deleted = store.clear_all()
    stats = store.get_stats(HONEYPOT_TARGET)
    await manager.broadcast({"type": "reset", "stats": stats})
    return {"status": "cleared", "deleted": deleted}


@app.websocket("/ws/attacks")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "init",
                "stats": store.get_stats(HONEYPOT_TARGET),
                "recent_events": store.query_events(limit=80),
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
