"use client";

import React from "react";
import { AttackEvent } from "@/types/threat";
import { X, ShieldAlert, Server, Terminal, MapPin, Cpu } from "lucide-react";

interface NodeInspectorModalProps {
  event: AttackEvent | null;
  onClose: () => void;
}

export default function NodeInspectorModal({
  event,
  onClose,
}: NodeInspectorModalProps) {
  if (!event) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 text-slate-800 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-slate-200 pb-3.5">
          <div>
            <div className="flex items-center gap-2">
              <ShieldAlert
                className="h-5 w-5"
                style={{ color: event.detection.color }}
              />
              <h3 className="text-base font-bold text-slate-900">
                {event.detection.display_label}
              </h3>
            </div>
            <p className="mt-0.5 text-xs font-mono text-slate-500">
              {event.source.region_label} → {event.honeypot} Honeypot ({event.protocol})
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close forensic inspector"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase text-slate-500 mb-1.5">
              <Server className="h-3.5 w-3.5 text-blue-600" /> Source Node
            </div>
            <div className="font-mono font-semibold text-slate-900">{event.source.vm_name}</div>
            <div className="font-mono text-blue-700 mt-0.5">{event.source.ip}</div>
            <div className="text-slate-600 mt-0.5">{event.source.provider}</div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5">{event.source.asn}</div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase text-slate-500 mb-1.5">
              <MapPin className="h-3.5 w-3.5 text-emerald-600" /> Geolocation & MITRE
            </div>
            <div className="font-semibold text-slate-900">
              {event.source.city}, {event.source.country}
            </div>
            <div className="font-mono text-slate-600 mt-0.5">
              Lat {event.source.lat.toFixed(2)}, Lon {event.source.lon.toFixed(2)}
            </div>
            <div className="mt-2 inline-block rounded-md bg-red-50 border border-red-200 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-700">
              {event.detection.mitre_id} • {event.detection.mitre_tactic}
            </div>
          </div>
        </div>

        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
          <div className="flex items-center justify-between mb-1.5">
            <span className="flex items-center gap-1.5 text-[11px] font-semibold uppercase text-slate-500">
              <Cpu className="h-3.5 w-3.5 text-amber-600" /> Behavioral Classification
            </span>
            <span className="rounded-md bg-amber-50 border border-amber-200 px-2 py-0.5 font-mono text-[11px] font-bold text-amber-800">
              Threat Score: {event.detection.threat_score}/100
            </span>
          </div>
          <p className="text-slate-700 leading-relaxed font-mono text-[11px]">
            {event.detection.behavior_signature}
          </p>
        </div>

        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-900 p-3.5 text-xs font-mono space-y-1.5 text-slate-200">
          <div className="flex items-center gap-1.5 text-[11px] uppercase text-slate-400">
            <Terminal className="h-3.5 w-3.5 text-blue-400" /> Captured Raw Telemetry
          </div>
          {event.telemetry.user_agent && (
            <div className="break-all">
              <span className="text-slate-400">User-Agent: </span>
              {event.telemetry.user_agent}
            </div>
          )}
          {event.telemetry.http_path && (
            <div className="text-sky-300 break-all">
              <span className="text-slate-400">HTTP Path: </span>
              {event.telemetry.http_path}
            </div>
          )}
          {event.telemetry.command && (
            <div className="text-rose-300 break-all">
              <span className="text-slate-400">Shell Cmd: </span>
              {event.telemetry.command}
            </div>
          )}
          <div className="text-slate-400">
            Rate: <span className="text-slate-200">{event.telemetry.requests_per_sec} req/s</span> •
            Event ID: <span className="text-slate-200">{event.id}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
