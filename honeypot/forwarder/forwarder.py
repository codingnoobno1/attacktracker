"""
Cowrie / T-Pot JSON Log Forwarder.
Tails cowrie.json in real time, extracts SSH brute-force attempts and
interactive malware shell commands, and pushes them to Sentinel-Map.
"""
import json
import os
import time
import httpx

COWRIE_LOG_PATH = os.getenv("COWRIE_LOG_PATH", "/logs/cowrie.json")
BACKEND_INGEST_URL = os.getenv("BACKEND_INGEST_URL", "http://localhost:8000/api/ingest")
SENTINEL_API_KEY = os.getenv("SENTINEL_API_KEY", "").strip()

INTERESTING_EVENTS = {
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.command.input",
    "cowrie.session.file_download",
}


def tail_file(path: str):
    while not os.path.exists(path):
        print(f"[forwarder] Waiting for {path} ...")
        time.sleep(2)

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            yield line


def main():
    print(f"[forwarder] Watching {COWRIE_LOG_PATH} -> {BACKEND_INGEST_URL}")
    with httpx.Client(timeout=3.0) as client:
        for line in tail_file(COWRIE_LOG_PATH):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue

            event_id = rec.get("eventid", "")
            if event_id not in INTERESTING_EVENTS:
                continue

            src_ip = rec.get("src_ip")
            if not src_ip:
                continue

            cmd = rec.get("input", "")
            if event_id == "cowrie.session.file_download":
                cmd = f"wget {rec.get('url', 'unknown-malware-url')}"

            payload = {
                "src_ip": src_ip,
                "honeypot": "Cowrie",
                "protocol": "SSH",
                "tool_hint": "cowrie-malware" if cmd else "cowrie-ssh",
                "user_agent": f"CowrieEvent:{event_id}",
                "command": cmd or None,
                "requests_per_sec": 2.5,
                "source_mode": "LIVE",
            }
            headers = {"X-API-Key": SENTINEL_API_KEY} if SENTINEL_API_KEY else {}
            try:
                client.post(BACKEND_INGEST_URL, json=payload, headers=headers)
            except Exception as exc:
                print(f"[forwarder] Post failed: {exc}")


if __name__ == "__main__":
    main()
