"use client";

import React from "react";
import { StatsSnapshot } from "@/types/threat";
import { Activity, Cloud, Server, AlertOctagon } from "lucide-react";

interface BehaviorAnalyticsProps {
  stats: StatsSnapshot;
}

export default function BehaviorAnalytics({ stats }: BehaviorAnalyticsProps) {
  const total = Math.max(stats.total_events, 1);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3.5">
      {/* Dynamic Attack Behavior Classification */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-blue-600" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
              Detected Attack Behaviors
            </h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            {stats.attack_breakdown.length} classes
          </span>
        </div>
        <div className="space-y-2.5">
          {stats.attack_breakdown.length === 0 ? (
            <p className="text-xs text-slate-400 py-4 text-center">
              No attack behaviors classified yet.
            </p>
          ) : (
            stats.attack_breakdown.slice(0, 6).map((item) => {
              const pct = Math.round((item.count / total) * 100);
              return (
                <div key={item.attack_type}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="font-medium text-slate-700 truncate pr-2">
                      {item.label}
                    </span>
                    <span
                      className="font-mono font-semibold shrink-0"
                      style={{ color: item.color }}
                    >
                      {item.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{ width: `${pct}%`, backgroundColor: item.color }}
                    />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Dynamic Active Honeypot Sensors (100% Data-Driven, Zero Hardcoded Names) */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-emerald-600" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
              Active Honeypot Sensors
            </h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            {stats.sensors.length} reporting
          </span>
        </div>

        {stats.sensors.length === 0 ? (
          <p className="text-xs text-slate-400 py-4 text-center">
            Waiting for first telemetry heartbeat from connected honeypot sensors.
          </p>
        ) : (
          <div className="space-y-2">
            {stats.sensors.map((sensor) => (
              <div
                key={sensor.name}
                className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    <span className="text-xs font-semibold text-slate-900 truncate">
                      {sensor.name}
                    </span>
                    {sensor.protocols.map((proto) => (
                      <span
                        key={proto}
                        className="rounded bg-white border border-slate-200 px-1.5 py-0.5 text-[9px] font-mono text-slate-600"
                      >
                        {proto}
                      </span>
                    ))}
                  </div>
                  <div className="mt-0.5 text-[10px] font-mono text-slate-500">
                    Last event: {new Date(sensor.last_seen).toLocaleTimeString([], { hour12: false })}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0 text-right">
                  {sensor.malicious_logs > 0 && (
                    <span className="inline-flex items-center gap-1 rounded-md bg-red-50 border border-red-200 px-1.5 py-0.5 text-[10px] font-mono font-semibold text-red-700">
                      <AlertOctagon className="h-3 w-3" />
                      {sensor.malicious_logs}
                    </span>
                  )}
                  <span className="font-mono text-sm font-bold text-slate-900">
                    {sensor.total_events}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Dynamic Top Attacking Source Regions */}
      <div className="enterprise-card rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Cloud className="h-4 w-4 text-indigo-600" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
              Top Attacking Source Regions
            </h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            {stats.top_regions.length} regions
          </span>
        </div>
        <div className="space-y-2">
          {stats.top_regions.length === 0 ? (
            <p className="text-xs text-slate-400 py-4 text-center">
              No active source regions recorded yet.
            </p>
          ) : (
            stats.top_regions.slice(0, 6).map((item) => {
              const pct = Math.round((item.count / total) * 100);
              return (
                <div key={item.region} className="flex items-center justify-between text-xs">
                  <span className="truncate font-medium text-slate-700 pr-2">
                    {item.region}
                  </span>
                  <span className="shrink-0 rounded-md bg-slate-100 border border-slate-200 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700">
                    {item.count} ({pct}%)
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
