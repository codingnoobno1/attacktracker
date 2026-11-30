"use client";

import React, { useMemo, useState } from "react";
import { AttackEvent } from "@/types/threat";
import { ShieldAlert, Terminal, Globe, Cpu, Search, Radio } from "lucide-react";

interface LiveFeedPanelProps {
  events: AttackEvent[];
  onSelectEvent: (event: AttackEvent) => void;
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-50 text-red-700 border-red-200",
  high: "bg-amber-50 text-amber-700 border-amber-200",
  medium: "bg-blue-50 text-blue-700 border-blue-200",
  low: "bg-emerald-50 text-emerald-700 border-emerald-200",
};

export default function LiveFeedPanel({
  events,
  onSelectEvent,
}: LiveFeedPanelProps) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (severityFilter !== "all" && ev.detection.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ev.source.ip.toLowerCase().includes(q) ||
        ev.source.region_label.toLowerCase().includes(q) ||
        ev.honeypot.toLowerCase().includes(q) ||
        ev.detection.display_label.toLowerCase().includes(q) ||
        ev.detection.mitre_id.toLowerCase().includes(q) ||
        ev.telemetry.command.toLowerCase().includes(q) ||
        ev.telemetry.http_path.toLowerCase().includes(q)
      );
    });
  }, [events, search, severityFilter]);

  return (
    <div className="enterprise-card flex h-full flex-col rounded-xl overflow-hidden">
      <div className="border-b border-slate-200 bg-slate-50/70 px-4 py-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-blue-600" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
              Live Threat Telemetry Feed
            </h2>
          </div>
          <span className="rounded-full bg-slate-200/80 px-2.5 py-0.5 text-[11px] font-mono font-medium text-slate-700">
            {filtered.length}
          </span>
        </div>

        {/* Search & Severity Filter */}
        <div className="mt-2.5 flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, region, MITRE, command..."
              className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs font-medium text-slate-700 focus:border-blue-500 focus:outline-none"
          >
            <option value="all">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-slate-100 p-2 space-y-1.5">
        {filtered.length === 0 ? (
          <div className="flex h-56 flex-col items-center justify-center px-6 text-center">
            <Radio className="h-7 w-7 text-slate-300 mb-2" />
            <p className="text-xs font-semibold text-slate-700">
              {events.length === 0
                ? "No live attacks captured yet"
                : "No events match current filter"}
            </p>
            <p className="mt-1 text-[11px] text-slate-500 leading-relaxed">
              {events.length === 0
                ? "Point Cowrie, CandyJar, T-Pot, or your Azure Terraform runners to the telemetry ingest endpoint to stream live detections."
                : "Try clearing the search query or severity filter."}
            </p>
          </div>
        ) : (
          filtered.map((ev) => {
            const timeStr = new Date(ev.timestamp).toLocaleTimeString([], {
              hour12: false,
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            });
            return (
              <button
                key={ev.id}
                onClick={() => onSelectEvent(ev)}
                className="w-full rounded-lg border border-slate-200/80 bg-white p-2.5 text-left transition hover:border-blue-300 hover:bg-blue-50/30"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: ev.detection.color }}
                    />
                    <span className="truncate text-xs font-semibold text-slate-900">
                      {ev.source.region_label}
                    </span>
                  </div>
                  <span
                    className={`shrink-0 rounded-md border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                      SEVERITY_STYLES[ev.detection.severity] || SEVERITY_STYLES.medium
                    }`}
                  >
                    {ev.detection.severity}
                  </span>
                </div>

                <div
                  className="mt-1 text-xs font-semibold"
                  style={{ color: ev.detection.color }}
                >
                  {ev.detection.display_label} • <span className="font-mono">{ev.detection.mitre_id}</span>
                </div>

                <p className="mt-1 line-clamp-2 text-[11px] text-slate-600 leading-snug">
                  {ev.detection.behavior_signature}
                </p>

                {ev.telemetry.command && (
                  <div className="mt-1.5 flex items-center gap-1.5 rounded-md bg-red-50 px-2 py-1 text-[10px] font-mono text-red-700 border border-red-200/80 truncate">
                    <Terminal className="h-3 w-3 shrink-0" />
                    <span className="truncate">{ev.telemetry.command}</span>
                  </div>
                )}

                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500">
                  <span className="flex items-center gap-1">
                    <Globe className="h-3 w-3 text-slate-400" />
                    {ev.source.ip}
                  </span>
                  <span className="flex items-center gap-1">
                    <Cpu className="h-3 w-3 text-slate-400" />
                    {ev.honeypot} ({ev.protocol})
                  </span>
                  <span>{timeStr}</span>
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
