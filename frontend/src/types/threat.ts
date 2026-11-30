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
}

export interface AttackEvent {
  id: string;
  timestamp: string;
  source: ThreatSource;
  target: ThreatTarget;
  honeypot: string;
  protocol: string;
  telemetry: ThreatTelemetry;
  detection: ThreatDetection;
}

export interface StatsSnapshot {
  total_events: number;
  unique_attackers: number;
  critical_threats: number;
  by_attack_type: Record<string, number>;
  by_honeypot: Record<string, number>;
  top_regions: { region: string; count: number }[];
  target: ThreatTarget;
}
