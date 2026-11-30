"""
CandyJar HTTP/API Decoy Honeypot.
Mimics an attractive enterprise API / admin portal to trap curl probes,
siege HTTP floods, credential stuffing, and web exploit scanners, then
forwards real-time telemetry to the Sentinel-Map backend.
"""
import asyncio
import os
import time
from collections import defaultdict, deque

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="CandyJar HTTP Decoy Honeypot")

BACKEND_INGEST_URL = os.getenv("BACKEND_INGEST_URL", "http://localhost:8000/api/ingest")
SENTINEL_API_KEY = os.getenv("SENTINEL_API_KEY", "").strip()
IP_WINDOW: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=150))
LAST_FORWARDED: dict[str, float] = {}


async def forward_event(payload: dict) -> None:
    headers = {"X-API-Key": SENTINEL_API_KEY} if SENTINEL_API_KEY else {}
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            await client.post(BACKEND_INGEST_URL, json=payload, headers=headers)
    except Exception:
        pass


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
async def catch_all(request: Request, full_path: str):
    now = time.time()
    # Respect X-Forwarded-For if behind reverse proxy, else client host
    forwarded_for = request.headers.get("x-forwarded-for")
    src_ip = (
        forwarded_for.split(",")[0].strip()
        if forwarded_for
        else (request.client.host if request.client else "127.0.0.1")
    )
    user_agent = request.headers.get("user-agent", "unknown")
    azure_region = request.headers.get("x-azure-region")
    vm_name = request.headers.get("x-runner-vm")
    tool_hint = request.headers.get("x-attack-tool")

    dq = IP_WINDOW[src_ip]
    dq.append(now)
    rps = sum(1 for t in dq if t >= now - 10.0) / 10.0

    # Throttle forwarding per IP to max ~2 events/sec during heavy Siege floods
    if now - LAST_FORWARDED.get(src_ip, 0.0) >= 0.45:
        LAST_FORWARDED[src_ip] = now
        payload = {
            "src_ip": src_ip,
            "honeypot": "CandyJar",
            "protocol": "HTTP",
            "azure_region": azure_region,
            "vm_name": vm_name,
            "tool_hint": tool_hint,
            "user_agent": user_agent,
            "http_path": f"/{full_path}",
            "requests_per_sec": round(max(rps, 1.0), 1),
            "source_mode": "LIVE",
        }
        asyncio.create_task(forward_event(payload))

    # Return realistic decoy response
    if "env" in full_path or "admin" in full_path or "login" in full_path:
        return JSONResponse(
            status_code=401,
            content={"error": "Unauthorized", "realm": "Enterprise-Gateway-v2"},
        )
    return JSONResponse(
        status_code=200,
        content={"status": "ok", "service": "enterprise-api-gateway", "node": "candyjar-01"},
    )
