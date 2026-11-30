"""
Enterprise Attack & Malware Behavior Detection Engine.
Analyzes live telemetry from Cowrie, T-Pot, CandyJar, and HTTP/SSH sensors to
classify attack behaviors (curl flood, siege DoS/DDoS, SSH brute-force, malware
dropper, web exploit, port scan), compute threat score, and map MITRE ATT&CK.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional


@dataclass
class DetectionResult:
    attack_type: str            # CURL_FLOOD | SIEGE_DDOS | MALWARE_DROPPER | SSH_BRUTEFORCE | WEB_EXPLOIT | PORT_SCAN
    display_label: str
    action_banner: str
    severity: str               # low | medium | high | critical
    threat_score: int           # 0 - 100
    mitre_id: str
    mitre_tactic: str
    behavior_signature: str
    color: str                  # Enterprise light-theme high-contrast hex


MALWARE_PATTERNS = [
    (r"(wget|curl).*\|\s*(sh|bash)", "Pipe-to-shell remote payload execution (Dropper)"),
    (r"(mirai|xmrig|kinsing|mozi|botnet|miner)", "Known botnet / cryptominer binary indicator"),
    (r"chmod\s+(\+x|777)", "Executable permission escalation on dropped binary"),
    (r"/tmp/\.|\/dev\/shm\/", "Stealth staging in temporary memory filesystem"),
    (r"base64\s+-d", "Obfuscated Base64 payload decoding"),
    (r"uname\s+-a|cat\s+/proc/cpuinfo", "Host architecture reconnaissance for binary selection"),
]

WEB_EXPLOIT_PATTERNS = [
    (r"(\.\./|\.\.\\)", "Directory path traversal probe"),
    (r"(union\s+select|or\s+1=1|sleep\()", "SQL Injection probing"),
    (r"(/\.env|/wp-admin|/phpmyadmin|/actuator|/cgi-bin)", "Sensitive endpoint / credential harvesting scan"),
    (r"(\$\{jndi:)", "Log4Shell (JNDI) remote code execution attempt"),
]


class BehaviorDetector:
    def __init__(self) -> None:
        self._ip_hits: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=250))

    def _record_and_rate(self, src_ip: str) -> float:
        now = time.time()
        dq = self._ip_hits[src_ip]
        dq.append(now)
        cutoff = now - 10.0
        recent = sum(1 for ts in dq if ts >= cutoff)
        return recent / 10.0

    def classify(
        self,
        src_ip: str,
        honeypot: str,
        protocol: str,
        tool_hint: Optional[str] = None,
        user_agent: Optional[str] = None,
        command: Optional[str] = None,
        http_path: Optional[str] = None,
        requests_per_sec: Optional[float] = None,
    ) -> DetectionResult:
        computed_rps = self._record_and_rate(src_ip)
        rps = max(computed_rps, requests_per_sec or 0.0)
        ua = (user_agent or "").lower()
        cmd = (command or "").strip()
        path = (http_path or "").strip()
        hint = (tool_hint or "").lower()

        # 1. Malware Behavior Detection (Cowrie / T-Pot shell commands)
        if cmd:
            for pattern, desc in MALWARE_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    return DetectionResult(
                        attack_type="MALWARE_DROPPER",
                        display_label="Malware Behavior / Dropper",
                        action_banner="Executing Malware Payload",
                        severity="critical",
                        threat_score=96,
                        mitre_id="T1059.004",
                        mitre_tactic="Execution / Unix Shell",
                        behavior_signature=f"{desc} -> `{cmd[:90]}`",
                        color="#dc2626",  # Enterprise Crimson
                    )

        # 2. Siege / DDoS HTTP Flood Detection
        if "siege" in ua or "siege" in hint or "ddos" in hint or "dos" in hint or rps >= 15.0:
            return DetectionResult(
                attack_type="SIEGE_DDOS",
                display_label="Siege / HTTP DoS Flood",
                action_banner="Launching Siege DoS Flood",
                severity="critical" if rps >= 25 else "high",
                threat_score=min(98, int(75 + min(rps, 23))),
                mitre_id="T1498.001",
                mitre_tactic="Impact / Direct Network Flood",
                behavior_signature=f"High-concurrency HTTP flood detected ({rps:.1f} req/s, UA: {user_agent or 'Siege'})",
                color="#d97706",  # Enterprise Amber
            )

        # 3. Curl Automated Probing / Flood Detection
        if "curl" in ua or "curl" in hint:
            severity = "high" if rps >= 5.0 else "medium"
            return DetectionResult(
                attack_type="CURL_FLOOD",
                display_label="Automated Curl Attack",
                action_banner="Performing CURL Requests",
                severity=severity,
                threat_score=min(88, int(62 + rps * 2)),
                mitre_id="T1595.002",
                mitre_tactic="Reconnaissance / Automated HTTP",
                behavior_signature=f"Automated curl probe targeting {path or '/'} ({rps:.1f} req/s)",
                color="#2563eb",  # Enterprise Cobalt Blue
            )

        # 4. Web Exploit / CandyJar HTTP Decoy Trigger
        if path:
            for pattern, desc in WEB_EXPLOIT_PATTERNS:
                if re.search(pattern, path, re.IGNORECASE):
                    return DetectionResult(
                        attack_type="WEB_EXPLOIT",
                        display_label="Web Exploit Probe",
                        action_banner="Probing Web Vulnerabilities",
                        severity="high",
                        threat_score=84,
                        mitre_id="T1190",
                        mitre_tactic="Initial Access / Exploit Public App",
                        behavior_signature=f"{desc} on `{path}`",
                        color="#7c3aed",  # Enterprise Violet
                    )

        # 5. Cowrie SSH / Telnet Brute-Force
        if honeypot.lower() in ("cowrie", "tpot-cowrie") or protocol.upper() in ("SSH", "TELNET"):
            return DetectionResult(
                attack_type="SSH_BRUTEFORCE",
                display_label="SSH Brute-Force (Cowrie)",
                action_banner="Running SSH Brute-Force",
                severity="high",
                threat_score=78,
                mitre_id="T1110.001",
                mitre_tactic="Credential Access / Password Guessing",
                behavior_signature=f"Repeated SSH authentication attempts captured by {honeypot}",
                color="#e11d48",  # Enterprise Rose
            )

        # 6. Default: Port / Network Scan
        return DetectionResult(
            attack_type="PORT_SCAN",
            display_label="Network Reconnaissance",
            action_banner="Scanning Honeypot Ports",
            severity="medium",
            threat_score=55,
            mitre_id="T1046",
            mitre_tactic="Discovery / Network Service Scan",
            behavior_signature=f"Network probe over {protocol.upper()} targeting {honeypot}",
            color="#059669",  # Enterprise Emerald
        )
