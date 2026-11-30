"use client";

import React from "react";
import { StatsSnapshot } from "@/types/threat";
import { Activity, Cloud, Server } from "lucide-react";

interface BehaviorAnalyticsProps {
  stats: StatsSnapshot;
}

const TYPE_META: Record<string, { label: string; color: string }> = {
  CURL_FLOOD: { label: "Curl Automated Flood", color: "#2563eb" },
  SIEGE_DDOS: { label: "Siege / HTTP DoS", color: "#d97706" },
  MALWARE_DROPPER: { label: "Malware Dropper", color: "#dc2626" },
  SSH_BRUTEFORCE: { label: "Cowrie SSH Brute-Force", color: "#e11d48" },
  WEB_EXPLOIT: { label: "CandyJar Web Exploit", color: "#7c3aed" },
  PORT_SCAN: { label: "Port / Network Scan", color: "#059669" },
};

export default function BehaviorAnalytics({ stats }: BehaviorAnalyticsProps) {
  const total = Math.max(stats.total_events, 1);
  const attackEntries = Object.entries(stats.by_attack_type).sort((a, b) => b[1] - a[1]);

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
      {/* Attack Behavior Classification */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center gap-2 mb-3">
          <Activity className="h-4 w-4 text-blue-600" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
            Detected Attack Behaviors
          </h3>
        </div>
        <div className="space-y-2.5">
          {attackEntries.length === 0 ? (
            <p className="text-xs text-slate-400">Awaiting classified telemetry events</p>
          ) : (
            attackEntries.slice(0, 5).map(([key, count]) => {
              const meta = TYPE_META[key] || { label: key, color: "#2563eb" };
              const pct = Math.round((count / total) * 100);
              return (
                <div key={key}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="font-medium text-slate-700">{meta.label}</span>
                    <span className="font-mono font-semibold" style={{ color: meta.color }}>
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{ width: `${pct}%`, backgroundColor: meta.color }}
                    />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Top Attacking Cloud / Geographic Regions */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center gap-2 mb-3">
          <Cloud className="h-4 w-4 text-indigo-600" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
            Top Attacking Source Regions
          </h3>
        </div>
        <div className="space-y-2">
          {stats.top_regions.length === 0 ? (
            <p className="text-xs text-slate-400">No active source regions recorded</p>
          ) : (
            stats.top_regions.slice(0, 5).map((item) => {
              const pct = Math.round((item.count / total) * 100);
              return (
                <div key={item.region} className="flex items-center justify-between text-xs">
                  <span className="truncate font-medium text-slate-700 pr-2">{item.region}</span>
                  <span className="shrink-0 rounded-md bg-slate-100 border border-slate-200 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700">
                    {item.count} ({pct}%)
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Honeypot Sensors Breakdown */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center gap-2 mb-3">
          <Server className="h-4 w-4 text-emerald-600" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
            Honeypot Sensor Ingestion
          </h3>
        </div>
        <div className="grid grid-cols-3 gap-2.5">
          {["CandyJar", "Cowrie", "T-Pot"].map((hp) => {
            const count = stats.by_honeypot[hp] || 0;
            return (
              <div
                key={hp}
                className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-center"
              >
                <div className="text-[11px] font-semibold uppercase text-slate-500">{hp}</div>
                <div className="mt-1 text-xl font-mono font-bold text-slate-900">
                  {count}
                </div>
                <div className="mt-1 flex items-center justify-center gap-1 text-[10px] font-medium text-emerald-600">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  Ready
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
