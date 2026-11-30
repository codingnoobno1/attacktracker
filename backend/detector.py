"""
Enterprise Behavioral Malware, Kill-Chain, Intent & Damage Detection Engine.
Dynamically inspects live telemetry (shell commands, HTTP paths, User-Agents,
request rates, protocols) to derive:
  - Attack classification, severity, threat score, MITRE ATT&CK mapping
  - Observed step-by-step execution / kill-chain stages (no hardcoded steps)
  - Plain-English attacker/malware intent summary
  - Potential damage & blast-radius assessment
  - Malicious logging alert flags & matched forensic indicators
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class KillChainStep:
    step_number: int
    stage: str          # e.g. "Reconnaissance", "Delivery", "Execution", "Impact"
    action: str         # Short title of observed action
    evidence: str       # Exact telemetry/command snippet observed
    intent: str         # Why the attacker/malware is performing this step
    risk: str           # "low" | "medium" | "high" | "critical"


@dataclass
class DetectionResult:
    attack_type: str
    display_label: str
    action_banner: str
    severity: str
    threat_score: int
    mitre_id: str
    mitre_tactic: str
    behavior_signature: str
    color: str
    is_malicious_log: bool = False
    malicious_indicators: list[str] = field(default_factory=list)
    intent_summary: str = ""
    damage_assessment: list[str] = field(default_factory=list)
    recommended_mitigation: str = ""
    kill_chain_steps: list[dict] = field(default_factory=list)


# Dynamic behavioral rules inspected against real shell commands
COMMAND_STEP_RULES = [
    (
        r"(uname\s+-a|cat\s+/proc/cpuinfo|lscpu|arch|whoami|id\b)",
        "Discovery",
        "Host & Architecture Profiling",
        "Fingerprints OS kernel, CPU architecture, and privileges to select a compatible malware binary.",
        "Host configuration disclosure enabling targeted binary deployment.",
        "medium",
    ),
    (
        r"(wget|curl|tftp|ftpget)\s+[^\s|;]+",
        "Delivery / Staging",
        "Remote Payload Download",
        "Fetches a remote second-stage script or compiled malware payload from an external C2/dropper server.",
        "Introduces untrusted malicious executable code onto the host filesystem.",
        "critical",
    ),
    (
        r"(base64\s+-d|xxd\s+-r|openssl\s+enc)",
        "Defense Evasion",
        "Obfuscated Payload Decoding",
        "Decodes hidden/encoded commands to bypass signature-based IDS and log monitors.",
        "Masks malicious logic from standard security auditing tools.",
        "high",
    ),
    (
        r"(/tmp/\.|/dev/shm/|/var/tmp/\.)",
        "Defense Evasion",
        "Stealth Filesystem Staging",
        "Writes hidden dot-files into world-writable or RAM-backed directories to evade detection.",
        "Establishes covert malware staging outside monitored system paths.",
        "high",
    ),
    (
        r"chmod\s+(\+x|777|755)",
        "Privilege / Execution Prep",
        "Executable Permission Modification",
        "Marks the downloaded or decoded payload as executable so it can be launched immediately.",
        "Prepares unauthorized binary for execution on the compromised host.",
        "high",
    ),
    (
        r"(\|\s*(sh|bash|ash|dash)|&&\s*\./|;\s*\./|/tmp/\.[a-zA-Z0-9_-]+|/dev/shm/\.[a-zA-Z0-9_-]+)",
        "Execution",
        "Malicious Payload Execution",
        "Directly executes the staged script or binary inside the shell session.",
        "Full arbitrary code execution; can enlist host into a botnet or deploy ransomware/cryptominer.",
        "critical",
    ),
    (
        r"(mirai|xmrig|kinsing|mozi|botnet|miner|kworker)",
        "Impact / Malware Family",
        "Known Botnet / Cryptominer Indicator",
        "Matches known IoT/Linux botnet or unauthorized cryptocurrency miner artifacts.",
        "Severe CPU/bandwidth hijacking, participation in outbound DDoS attacks, and persistent compromise.",
        "critical",
    ),
    (
        r"(crontab|/etc/rc\.local|authorized_keys|systemctl\s+enable|nohup)",
        "Persistence",
        "Persistence Mechanism Installation",
        "Attempts to survive reboots or maintain unauthorized SSH backdoor access.",
        "Long-term unauthorized foothold on the system.",
        "critical",
    ),
]

WEB_EXPLOIT_RULES = [
    (
        r"(\.\./|\.\.\\|%2e%2e)",
        "Initial Access",
        "Directory Path Traversal",
        "Attempts to escape web root to read sensitive OS files such as /etc/passwd.",
        "Unauthorized disclosure of system credentials, private keys, or configuration files.",
        "high",
    ),
    (
        r"(union\s+select|or\s+1=1|sleep\(|benchmark\()",
        "Initial Access",
        "SQL Injection Probe",
        "Injects SQL syntax into HTTP parameters to extract or tamper with backend database records.",
        "Database exfiltration, authentication bypass, or destructive data modification.",
        "critical",
    ),
    (
        r"(/\.env|/wp-admin|/phpmyadmin|/actuator|/cgi-bin|/admin/config)",
        "Reconnaissance / Credential Access",
        "Sensitive Endpoint & Secret Harvesting",
        "Scans for exposed environment files, admin consoles, or misconfigured APIs to steal secrets.",
        "Leakage of cloud API keys, database passwords, and administrative control.",
        "high",
    ),
    (
        r"(\$\{jndi:)",
        "Execution",
        "Log4Shell (JNDI) RCE Attempt",
        "Injects JNDI lookup payload into HTTP headers/paths to trigger remote Java class loading.",
        "Unauthenticated remote code execution on vulnerable JVM services.",
        "critical",
    ),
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

        steps: list[KillChainStep] = []
        indicators: list[str] = []
        damages: list[str] = []

        # Step 1: Always record the actual observed network entry from telemetry
        entry_evidence = f"{protocol.upper()} -> {honeypot}"
        if path:
            entry_evidence += f" {path}"
        elif cmd:
            entry_evidence += " (interactive shell)"
        steps.append(
            KillChainStep(
                step_number=1,
                stage="Initial Contact",
                action=f"Inbound {protocol.upper()} Connection to {honeypot}",
                evidence=entry_evidence,
                intent=f"Source {src_ip} initiated contact with the {honeypot} sensor.",
                risk="low",
            )
        )

        # 1. Dynamic Shell / Malware Behavior Analysis (Cowrie / T-Pot)
        if cmd:
            for pattern, stage, action, intent, damage, risk in COMMAND_STEP_RULES:
                match = re.search(pattern, cmd, re.IGNORECASE)
                if match:
                    matched_text = match.group(0)
                    indicators.append(f"{action}: `{matched_text}`")
                    if damage not in damages:
                        damages.append(damage)
                    steps.append(
                        KillChainStep(
                            step_number=len(steps) + 1,
                            stage=stage,
                            action=action,
                            evidence=matched_text,
                            intent=intent,
                            risk=risk,
                        )
                    )

            if indicators:
                return DetectionResult(
                    attack_type="MALWARE_DROPPER",
                    display_label="Malware Behavior / Dropper",
                    action_banner="Executing Malware Payload",
                    severity="critical",
                    threat_score=min(99, 86 + len(indicators) * 3),
                    mitre_id="T1059.004",
                    mitre_tactic="Execution / Unix Shell",
                    behavior_signature=f"Observed {len(indicators)} malicious shell stage(s): {'; '.join(indicators[:3])}",
                    color="#dc2626",
                    is_malicious_log=True,
                    malicious_indicators=indicators,
                    intent_summary=(
                        "Automated post-exploitation dropper attempting to profile the host, "
                        "stage a remote binary, and execute unauthorized malware payloads."
                    ),
                    damage_assessment=damages,
                    recommended_mitigation=(
                        f"Block source IP {src_ip} at perimeter firewall, sinkhole referenced C2 URLs, "
                        "and preserve captured Cowrie/T-Pot session artifact for sandbox malware analysis."
                    ),
                    kill_chain_steps=[s.__dict__ for s in steps],
                )

        # 2. Siege / High-Concurrency HTTP DoS/DDoS Flood
        if "siege" in ua or "siege" in hint or "ddos" in hint or "dos" in hint or rps >= 15.0:
            indicators.append(f"High-rate HTTP flood ({rps:.1f} req/s)")
            if user_agent:
                indicators.append(f"Stress-tool UA: {user_agent}")
            steps.append(
                KillChainStep(
                    step_number=2,
                    stage="Resource Exhaustion",
                    action="High-Concurrency HTTP Flood (Siege / DoS)",
                    evidence=f"{rps:.1f} req/s targeting {path or '/'} (UA: {user_agent or 'N/A'})",
                    intent="Overwhelm web server worker threads, connection pools, and upstream bandwidth.",
                    risk="critical" if rps >= 25 else "high",
                )
            )
            return DetectionResult(
                attack_type="SIEGE_DDOS",
                display_label="Siege / HTTP DoS Flood",
                action_banner="Launching Siege DoS Flood",
                severity="critical" if rps >= 25 else "high",
                threat_score=min(98, int(75 + min(rps, 23))),
                mitre_id="T1498.001",
                mitre_tactic="Impact / Direct Network Flood",
                behavior_signature=f"High-concurrency HTTP flood detected ({rps:.1f} req/s, UA: {user_agent or 'Siege'})",
                color="#d97706",
                is_malicious_log=True,
                malicious_indicators=indicators,
                intent_summary=(
                    "Application-layer Denial-of-Service (DoS/DDoS) flood attempting to degrade service "
                    "availability and saturate compute/network capacity."
                ),
                damage_assessment=[
                    "Service unavailability / HTTP 503 outage for legitimate users.",
                    "Exhaustion of web worker threads, memory, and ingress bandwidth.",
                    "Potential cascading latency across downstream databases and APIs.",
                ],
                recommended_mitigation=(
                    f"Enforce rate-limiting / WAF challenge for {src_ip}, enable L7 DDoS protection, "
                    "and block automated stress-testing User-Agents at the edge."
                ),
                kill_chain_steps=[s.__dict__ for s in steps],
            )

        # 3. Web Exploit / CandyJar HTTP Decoy Triggers
        if path:
            for pattern, stage, action, intent, damage, risk in WEB_EXPLOIT_RULES:
                match = re.search(pattern, path, re.IGNORECASE)
                if match:
                    indicators.append(f"{action}: `{match.group(0)}`")
                    if damage not in damages:
                        damages.append(damage)
                    steps.append(
                        KillChainStep(
                            step_number=len(steps) + 1,
                            stage=stage,
                            action=action,
                            evidence=path,
                            intent=intent,
                            risk=risk,
                        )
                    )
            if indicators:
                return DetectionResult(
                    attack_type="WEB_EXPLOIT",
                    display_label="Web Exploit Probe",
                    action_banner="Probing Web Vulnerabilities",
                    severity="critical" if any(s.risk == "critical" for s in steps) else "high",
                    threat_score=88,
                    mitre_id="T1190",
                    mitre_tactic="Initial Access / Exploit Public App",
                    behavior_signature=f"Exploit probe on `{path}`: {'; '.join(indicators)}",
                    color="#7c3aed",
                    is_malicious_log=True,
                    malicious_indicators=indicators,
                    intent_summary=(
                        "Automated vulnerability exploitation targeting exposed secrets, "
                        "path traversal flaws, SQL injection, or remote code execution."
                    ),
                    damage_assessment=damages,
                    recommended_mitigation=(
                        f"Apply WAF virtual patching for matched pattern, deny access to sensitive paths, "
                        f"and quarantine traffic from {src_ip}."
                    ),
                    kill_chain_steps=[s.__dict__ for s in steps],
                )

        # 4. Automated Curl Probing / Flood
        if "curl" in ua or "curl" in hint:
            is_burst = rps >= 5.0
            indicators.append(f"Automated curl client ({rps:.1f} req/s)")
            if path:
                indicators.append(f"Targeted endpoint: {path}")
            steps.append(
                KillChainStep(
                    step_number=2,
                    stage="Reconnaissance",
                    action="Scripted HTTP Probing via Curl",
                    evidence=f"UA: {user_agent or 'curl'} -> {path or '/'} ({rps:.1f} req/s)",
                    intent="Enumerate API endpoints, test authentication responses, or generate automated request volume.",
                    risk="high" if is_burst else "medium",
                )
            )
            return DetectionResult(
                attack_type="CURL_FLOOD",
                display_label="Automated Curl Attack",
                action_banner="Performing CURL Requests",
                severity="high" if is_burst else "medium",
                threat_score=min(88, int(62 + rps * 2)),
                mitre_id="T1595.002",
                mitre_tactic="Reconnaissance / Automated HTTP",
                behavior_signature=f"Automated curl probe targeting {path or '/'} ({rps:.1f} req/s)",
                color="#2563eb",
                is_malicious_log=is_burst or bool(path and path != "/"),
                malicious_indicators=indicators,
                intent_summary=(
                    "Scripted HTTP reconnaissance or credential/API enumeration originating from an automated cloud/CLI runner."
                ),
                damage_assessment=[
                    "API endpoint mapping and attack-surface discovery for follow-on exploits.",
                    "Elevated server load and log noise if sustained at high request rates.",
                ],
                recommended_mitigation=(
                    f"Apply per-IP rate limiting for {src_ip} and monitor for follow-on exploit payloads."
                ),
                kill_chain_steps=[s.__dict__ for s in steps],
            )

        # 5. Cowrie SSH / Telnet Brute-Force
        if honeypot.lower() in ("cowrie", "tpot-cowrie") or protocol.upper() in ("SSH", "TELNET"):
            indicators.append(f"Unauthorized {protocol.upper()} authentication attempt")
            steps.append(
                KillChainStep(
                    step_number=2,
                    stage="Credential Access",
                    action=f"{protocol.upper()} Credential Brute-Force",
                    evidence=f"{user_agent or protocol.upper()} login attempt against {honeypot}",
                    intent="Gain interactive shell access by guessing weak or default SSH/Telnet credentials.",
                    risk="high",
                )
            )
            return DetectionResult(
                attack_type="SSH_BRUTEFORCE",
                display_label="SSH Brute-Force (Cowrie)",
                action_banner="Running SSH Brute-Force",
                severity="high",
                threat_score=78,
                mitre_id="T1110.001",
                mitre_tactic="Credential Access / Password Guessing",
                behavior_signature=f"Repeated {protocol.upper()} authentication attempts captured by {honeypot}",
                color="#e11d48",
                is_malicious_log=True,
                malicious_indicators=indicators,
                intent_summary=(
                    "Automated credential stuffing / brute-force campaign seeking interactive shell access for botnet recruitment."
                ),
                damage_assessment=[
                    "Unauthorized root or user shell access if weak credentials exist in production.",
                    "Gateway to post-exploitation malware deployment and lateral movement.",
                ],
                recommended_mitigation=(
                    f"Disable password SSH auth in production (enforce SSH keys/MFA) and block {src_ip} via Fail2Ban/firewall."
                ),
                kill_chain_steps=[s.__dict__ for s in steps],
            )

        # 6. Default: Port / Network Reconnaissance
        steps.append(
            KillChainStep(
                step_number=2,
                stage="Discovery",
                action="Network Service Probing",
                evidence=f"{protocol.upper()} probe on {honeypot}",
                intent="Identify exposed network ports and service banners.",
                risk="medium",
            )
        )
        return DetectionResult(
            attack_type="PORT_SCAN",
            display_label="Network Reconnaissance",
            action_banner="Scanning Honeypot Ports",
            severity="medium",
            threat_score=55,
            mitre_id="T1046",
            mitre_tactic="Discovery / Network Service Scan",
            behavior_signature=f"Network probe over {protocol.upper()} targeting {honeypot}",
            color="#059669",
            is_malicious_log=False,
            malicious_indicators=[],
            intent_summary="External host scanning exposed ports and service fingerprints.",
            damage_assessment=[
                "Exposure of open service banners that can guide targeted exploitation."
            ],
            recommended_mitigation=f"Restrict unnecessary ingress ports and correlate {src_ip} against threat intel feeds.",
            kill_chain_steps=[s.__dict__ for s in steps],
        )
