"""
Sentinel-Map Azure VM Tracker Server (Read-Only Telemetry & Health Agent).
Installed as a systemd service on each Azure VM via Terraform cloud-init.
Exposes read-only /health and /status endpoints reporting real VM uptime,
CPU load, memory usage, region, and hostname for fleet tracking.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VM_NAME = os.getenv("VM_NAME", socket.gethostname())
AZURE_REGION = os.getenv("AZURE_REGION", "unknown")
PORT = int(os.getenv("TRACKER_PORT", "9000"))
START_TIME = time.time()


def get_memory_info() -> dict[str, int]:
    """Reads real Linux /proc/meminfo when running on Azure Ubuntu VMs."""
    mem_total_kb = 0
    mem_avail_kb = 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail_kb = int(line.split()[1])
    except OSError:
        pass
    return {
        "total_mb": round(mem_total_kb / 1024),
        "available_mb": round(mem_avail_kb / 1024),
    }


def get_load_avg() -> list[float]:
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):
        return [0.0, 0.0, 0.0]


def build_status_payload() -> dict:
    return {
        "status": "online",
        "vm_name": VM_NAME,
        "azure_region": AZURE_REGION,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "uptime_seconds": int(time.time() - START_TIME),
        "load_avg": get_load_avg(),
        "memory": get_memory_info(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


class VMTrackerHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in ("/", "/health", "/status"):
            self._send_json(200, build_status_payload())
        else:
            self._send_json(404, {"error": "Not found", "endpoints": ["/health", "/status"]})

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), VMTrackerHandler)
    print(f"[vm-tracker] Listening on 0.0.0.0:{PORT} (vm={VM_NAME}, region={AZURE_REGION})")
    server.serve_forever()


if __name__ == "__main__":
    main()
