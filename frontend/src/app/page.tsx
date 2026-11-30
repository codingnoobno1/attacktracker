"use client";

import React, { useEffect, useState, useCallback } from "react";
import AttackGlobe3D from "@/components/AttackGlobe3D";
import LiveFeedPanel from "@/components/LiveFeedPanel";
import BehaviorAnalytics from "@/components/BehaviorAnalytics";
import NodeInspectorModal from "@/components/NodeInspectorModal";
import { AttackEvent, StatsSnapshot } from "@/types/threat";
import {
  ShieldCheck,
  Radio,
  Download,
  Trash2,
  AlertTriangle,
  Users,
  Activity,
  Server,
  Terminal,
} from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const WS_URL = process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8000/ws/attacks";

const DEFAULT_STATS: StatsSnapshot = {
  total_events: 0,
  unique_attackers: 0,
  critical_threats: 0,
  by_attack_type: {},
  by_honeypot: {},
  top_regions: [],
  target: {
    name: "Sentinel Honeypot Cluster (T-Pot / Cowrie / CandyJar)",
    city: "New Delhi",
    country: "India",
    lat: 28.6139,
    lon: 77.209,
    ip: "10.0.0.10",
  },
};

export default function HomePage() {
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [stats, setStats] = useState<StatsSnapshot>(DEFAULT_STATS);
  const [connected, setConnected] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<AttackEvent | null>(null);
  const [showIngestGuide, setShowIngestGuide] = useState(false);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let closedByCleanup = false;

    const connect = () => {
      ws = new WebSocket(WS_URL);

      ws.onopen = () => setConnected(true);

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(msg.data);
          if (data.type === "init") {
            setStats(data.stats);
            setEvents(data.recent_events || []);
          } else if (data.type === "attack_event") {
            setStats(data.stats);
            setEvents((prev) => [data.event, ...prev].slice(0, 120));
          } else if (data.type === "reset") {
            setStats(data.stats);
            setEvents([]);
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!closedByCleanup) {
          reconnectTimer = setTimeout(connect, 2500);
        }
      };

      ws.onerror = () => ws?.close();
    };

    connect();

    return () => {
      closedByCleanup = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, []);

  const clearForensics = useCallback(async () => {
    if (!window.confirm("Clear all stored forensic telemetry records from SQLite?")) {
      return;
    }
    try {
      await fetch(`${API_BASE}/api/events`, { method: "DELETE" });
    } catch {
      // backend unreachable
    }
  }, []);

  const latestEvent = events[0];
  const activeSensorCount = Object.keys(stats.by_honeypot).length;

  return (
    <main className="enterprise-surface min-h-screen w-full text-slate-900 flex flex-col">
      {/* Enterprise White Top Navigation Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 px-4 py-3 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1680px] flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base md:text-lg font-bold tracking-tight text-slate-900">
                  Sentinel-Map Enterprise
                </h1>
                <span className="rounded-full bg-blue-50 border border-blue-200 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-blue-700">
                  Live Telemetry Only
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Real-Time Honeypot Threat Map & Malware Behavior Platform (T-Pot • Cowrie • CandyJar • Azure)
              </p>
            </div>
          </div>

          {/* Live Status & Forensic Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium">
              <Radio
                className={`h-3.5 w-3.5 ${
                  connected ? "text-emerald-600 animate-pulse" : "text-red-500"
                }`}
              />
              <span className={connected ? "text-emerald-700" : "text-red-600"}>
                {connected ? "Telemetry Stream Connected" : "Reconnecting..."}
              </span>
            </div>

            <button
              onClick={() => setShowIngestGuide((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition"
            >
              <Terminal className="h-3.5 w-3.5 text-blue-600" />
              Sensor Setup
            </button>

            <a
              href={`${API_BASE}/api/export/csv`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition"
            >
              <Download className="h-3.5 w-3.5 text-slate-500" />
              Export CSV
            </a>

            <a
              href={`${API_BASE}/api/export/json`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition"
            >
              <Download className="h-3.5 w-3.5 text-slate-500" />
              JSON
            </a>

            <button
              onClick={clearForensics}
              title="Clear forensic database"
              className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-500 hover:border-red-200 hover:bg-red-50 hover:text-red-600 transition"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto flex w-full max-w-[1680px] flex-1 flex-col gap-3.5 p-3.5 md:p-4">
        {/* Optional Collapsible Live Sensor Quick-Connect Panel */}
        {showIngestGuide && (
          <div className="enterprise-card rounded-xl p-4 bg-blue-50/40 border-blue-200">
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-xs font-bold uppercase tracking-wider text-blue-900">
                Real Telemetry Ingestion Endpoints (Zero Synthetic Data)
              </h2>
              <button
                onClick={() => setShowIngestGuide(false)}
                className="text-xs font-medium text-blue-700 hover:underline"
              >
                Hide
              </button>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-slate-200 bg-white p-3">
                <div className="font-semibold text-slate-800 mb-1">
                  1. Direct Honeypot / Azure Runner Ingest (`POST {API_BASE}/api/ingest`)
                </div>
                <pre className="overflow-x-auto rounded bg-slate-900 p-2.5 text-[11px] font-mono text-slate-100">
{`curl -X POST ${API_BASE}/api/ingest \\
  -H "Content-Type: application/json" \\
  -d '{"src_ip":"20.84.112.45","azure_region":"eastus","vm_name":"tf-runner-azure-eastus","honeypot":"CandyJar","protocol":"HTTP","tool_hint":"curl","user_agent":"curl/8.5.0","http_path":"/api/v1/auth/login","requests_per_sec":12.5}'`}
                </pre>
              </div>
              <div className="rounded-lg border border-slate-200 bg-white p-3">
                <div className="font-semibold text-slate-800 mb-1">
                  2. Live Docker Honeypots (Cowrie SSH + CandyJar HTTP)
                </div>
                <pre className="overflow-x-auto rounded bg-slate-900 p-2.5 text-[11px] font-mono text-slate-100">
{`cd honeypot && docker compose up -d --build
# Then target CandyJar (port 8080) or Cowrie (port 2222) from Azure Terraform runners`}
                </pre>
              </div>
            </div>
          </div>
        )}

        {/* Executive KPI Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="enterprise-card rounded-xl p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Captured Events
              </p>
              <p className="mt-1 text-2xl font-mono font-bold text-slate-900">
                {stats.total_events.toLocaleString()}
              </p>
            </div>
            <div className="rounded-lg bg-blue-50 p-2.5 text-blue-600">
              <Activity className="h-5 w-5" />
            </div>
          </div>

          <div className="enterprise-card rounded-xl p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Unique Attacker IPs
              </p>
              <p className="mt-1 text-2xl font-mono font-bold text-slate-900">
                {stats.unique_attackers.toLocaleString()}
              </p>
            </div>
            <div className="rounded-lg bg-indigo-50 p-2.5 text-indigo-600">
              <Users className="h-5 w-5" />
            </div>
          </div>

          <div className="enterprise-card rounded-xl p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Critical Threats
              </p>
              <p className="mt-1 text-2xl font-mono font-bold text-red-600">
                {stats.critical_threats.toLocaleString()}
              </p>
            </div>
            <div className="rounded-lg bg-red-50 p-2.5 text-red-600">
              <AlertTriangle className="h-5 w-5" />
            </div>
          </div>

          <div className="enterprise-card rounded-xl p-3.5 flex items-center justify-between">
            <div className="min-w-0 pr-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Latest Detection
              </p>
              {latestEvent ? (
                <button
                  onClick={() => setSelectedEvent(latestEvent)}
                  className="mt-1 block truncate text-left text-xs font-semibold text-blue-700 hover:underline max-w-full"
                >
                  {latestEvent.source.region_label} • {latestEvent.detection.action_banner}
                </button>
              ) : (
                <p className="mt-1 text-xs font-medium text-slate-400">
                  {activeSensorCount > 0 ? `${activeSensorCount} sensors reporting` : "Awaiting telemetry"}
                </p>
              )}
            </div>
            <div className="rounded-lg bg-emerald-50 p-2.5 text-emerald-600 shrink-0">
              <Server className="h-5 w-5" />
            </div>
          </div>
        </div>

        {/* Center Grid: 3D Globe + Live Threat Feed */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 flex-1 min-h-[520px]">
          <div className="lg:col-span-8 xl:col-span-9 min-h-[480px]">
            <AttackGlobe3D
              events={events}
              target={stats.target}
              onSelectEvent={setSelectedEvent}
            />
          </div>
          <div className="lg:col-span-4 xl:col-span-3 max-h-[600px] lg:max-h-none">
            <LiveFeedPanel events={events} onSelectEvent={setSelectedEvent} />
          </div>
        </div>

        {/* Bottom Behavioral Analytics Row */}
        <BehaviorAnalytics stats={stats} />
      </div>

      {/* Forensic Node Inspector Modal */}
      <NodeInspectorModal
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
      />
    </main>
  );
}
