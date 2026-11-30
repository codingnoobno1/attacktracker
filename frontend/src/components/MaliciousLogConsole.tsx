"use client";

import React, { useMemo, useState } from "react";
import { AttackEvent } from "@/types/threat";
import { AlertOctagon, FileText, Search, ShieldAlert, Terminal } from "lucide-react";

interface MaliciousLogConsoleProps {
  events: AttackEvent[];
  onSelectEvent: (event: AttackEvent) => void;
}

export default function MaliciousLogConsole({
  events,
  onSelectEvent,
}: MaliciousLogConsoleProps) {
  const [maliciousOnly, setMaliciousOnly] = useState(false);
  const [sensorFilter, setSensorFilter] = useState("all");
  const [query, setQuery] = useState("");

  // Dynamically derive available sensors from real ingested events (no hardcoding)
  const availableSensors = useMemo(() => {
    const set = new Set<string>();
    events.forEach((ev) => set.add(ev.honeypot));
    return Array.from(set).sort();
  }, [events]);

  const maliciousCount = useMemo(
    () => events.filter((ev) => ev.logging.is_malicious).length,
    [events]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (maliciousOnly && !ev.logging.is_malicious) return false;
      if (sensorFilter !== "all" && ev.honeypot !== sensorFilter) return false;
      if (!q) return true;
      return (
        ev.logging.raw_log.toLowerCase().includes(q) ||
        ev.source.ip.toLowerCase().includes(q) ||
        ev.honeypot.toLowerCase().includes(q) ||
        ev.detection.display_label.toLowerCase().includes(q) ||
        ev.logging.indicators.some((i) => i.toLowerCase().includes(q))
      );
    });
  }, [events, maliciousOnly, sensorFilter, query]);

  return (
    <div className="enterprise-card rounded-xl overflow-hidden flex flex-col">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/80 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <Terminal className="h-4 w-4 text-blue-600" />
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-900">
            SIEM Live Logging & Malicious Alert Tracker
          </h2>
          <span className="rounded-full bg-red-50 border border-red-200 px-2.5 py-0.5 text-[11px] font-mono font-semibold text-red-700">
            {maliciousCount} Malicious Alerts
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs">
            <button
              onClick={() => setMaliciousOnly(false)}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                !maliciousOnly
                  ? "bg-slate-900 text-white"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              All Logs ({events.length})
            </button>
            <button
              onClick={() => setMaliciousOnly(true)}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                maliciousOnly
                  ? "bg-red-600 text-white"
                  : "text-red-700 hover:bg-red-50"
              }`}
            >
              Malicious Alerts ({maliciousCount})
            </button>
          </div>

          <select
            value={sensorFilter}
            onChange={(e) => setSensorFilter(e.target.value)}
            aria-label="Filter logs by honeypot sensor"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-blue-500 focus:outline-none"
          >
            <option value="all">All Sensors ({availableSensors.length})</option>
            {availableSensors.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search raw logs, IPs, indicators..."
              className="w-56 rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>
        </div>
      </div>

      {/* Log Table */}
      <div className="overflow-x-auto max-h-[560px] overflow-y-auto">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 px-6 text-center">
            <FileText className="h-8 w-8 text-slate-300 mb-2" />
            <p className="text-sm font-semibold text-slate-700">
              {events.length === 0
                ? "No telemetry logs ingested yet"
                : "No log entries match the active filters"}
            </p>
            <p className="mt-1 text-xs text-slate-500 max-w-md">
              Real-time logs from Cowrie, CandyJar, T-Pot, and connected sensors appear here automatically, with malicious commands and floods highlighted in red.
            </p>
          </div>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 bg-slate-100/95 backdrop-blur border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th className="px-3.5 py-2.5">Status</th>
                <th className="px-3.5 py-2.5">Timestamp</th>
                <th className="px-3.5 py-2.5">Sensor</th>
                <th className="px-3.5 py-2.5">Source IP / Region</th>
                <th className="px-3.5 py-2.5">Raw Log & Matched Malicious Indicators</th>
                <th className="px-3.5 py-2.5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filtered.map((ev) => {
                const isMal = ev.logging.is_malicious;
                const timeStr = new Date(ev.timestamp).toLocaleTimeString([], {
                  hour12: false,
                  hour: "2-digit",
                  minute: "2-digit",
                  second: "2-digit",
                });
                return (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className={`cursor-pointer transition ${
                      isMal
                        ? "bg-red-50/55 hover:bg-red-50 border-l-4 border-l-red-600"
                        : "bg-white hover:bg-slate-50 border-l-4 border-l-transparent"
                    }`}
                  >
                    <td className="px-3.5 py-2.5 whitespace-nowrap">
                      {isMal ? (
                        <span className="inline-flex items-center gap-1 rounded-md bg-red-600 px-2 py-0.5 text-[10px] font-bold uppercase text-white shadow-sm">
                          <AlertOctagon className="h-3 w-3" /> ALERT
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-md bg-slate-100 border border-slate-200 px-2 py-0.5 text-[10px] font-semibold uppercase text-slate-600">
                          INFO
                        </span>
                      )}
                    </td>
                    <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                      {timeStr}
                    </td>
                    <td className="px-3.5 py-2.5 whitespace-nowrap">
                      <span className="rounded bg-white border border-slate-200 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
                        {ev.honeypot}
                      </span>
                    </td>
                    <td className="px-3.5 py-2.5 whitespace-nowrap">
                      <div className="font-mono font-semibold text-slate-900">{ev.source.ip}</div>
                      <div className="text-[11px] text-slate-500">{ev.source.region_label}</div>
                    </td>
                    <td className="px-3.5 py-2.5 max-w-[540px]">
                      <div
                        className={`font-mono text-[11px] break-all ${
                          isMal ? "text-red-950 font-medium" : "text-slate-700"
                        }`}
                      >
                        {ev.logging.raw_log}
                      </div>
                      {ev.logging.indicators.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {ev.logging.indicators.map((ind, idx) => (
                            <span
                              key={idx}
                              className="inline-flex items-center gap-1 rounded bg-red-100 border border-red-200 px-1.5 py-0.5 text-[10px] font-mono font-medium text-red-800"
                            >
                              <ShieldAlert className="h-2.5 w-2.5 shrink-0" />
                              {ind}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-3.5 py-2.5 text-right whitespace-nowrap">
                      <span
                        className="rounded-md px-2 py-0.5 font-mono text-xs font-bold"
                        style={{
                          color: ev.detection.color,
                          backgroundColor: `${ev.detection.color}15`,
                        }}
                      >
                        {ev.detection.threat_score}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
