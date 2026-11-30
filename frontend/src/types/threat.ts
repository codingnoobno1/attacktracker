export interface ThreatSource {
  ip: string;
  lat: number;
  lon: number;
  city: string;
  country: string;
  country_code: string;
  provider: string;
  region_label: string;
  asn: string;
  vm_name: string;
}

export interface ThreatTarget {
  name: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  ip: string;
}

export interface ThreatTelemetry {
  user_agent: string;
  http_path: string;
  command: string;
  requests_per_sec: number;
}

export interface ThreatLogging {
  raw_log: string;
  is_malicious: boolean;
  alert_level: "ALERT" | "INFO";
  indicators: string[];
}

export interface KillChainStep {
  step_number: number;
  stage: string;
  action: string;
  evidence: string;
  intent: string;
  risk: "low" | "medium" | "high" | "critical";
}

export interface ThreatDetection {
  attack_type: string;
  display_label: string;
  action_banner: string;
  severity: "low" | "medium" | "high" | "critical";
  threat_score: number;
  mitre_id: string;
  mitre_tactic: string;
  behavior_signature: string;
  color: string;
  intent_summary: string;
  damage_assessment: string[];
  recommended_mitigation: string;
  kill_chain_steps: KillChainStep[];
}

export interface AttackEvent {
  id: string;
  timestamp: string;
  source: ThreatSource;
  target: ThreatTarget;
  honeypot: string;
  protocol: string;
  telemetry: ThreatTelemetry;
  logging: ThreatLogging;
  detection: ThreatDetection;
}

export interface AttackBreakdownItem {
  attack_type: string;
  label: string;
  color: string;
  count: number;
}

export interface SensorSummary {
  name: string;
  total_events: number;
  critical_events: number;
  malicious_logs: number;
  last_seen: string;
  protocols: string[];
}

export interface StatsSnapshot {
  total_events: number;
  unique_attackers: number;
  critical_threats: number;
  malicious_logs: number;
  avg_threat_score: number;
  active_sensors: number;
  attack_breakdown: AttackBreakdownItem[];
  sensors: SensorSummary[];
  top_regions: { region: string; count: number }[];
  target: ThreatTarget;
}
