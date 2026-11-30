"use client";

import React from "react";
import { AttackEvent } from "@/types/threat";
import { X, ShieldAlert, Server, Terminal, MapPin, Flame, Crosshair, ShieldCheck } from "lucide-react";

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
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 text-slate-800 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-slate-200 pb-3.5">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <ShieldAlert
                className="h-5 w-5"
                style={{ color: event.detection.color }}
              />
              <h3 className="text-base font-bold text-slate-900">
                {event.detection.display_label}
              </h3>
              {event.logging.is_malicious && (
                <span className="rounded bg-red-600 px-2 py-0.5 text-[10px] font-semibold uppercase text-white">
                  Malicious Log Alert
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs font-mono text-slate-500">
              {event.source.region_label} → {event.honeypot} ({event.protocol}) • Threat Score {event.detection.threat_score}/100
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

        {/* Intent & Damage */}
        <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="rounded-xl border border-blue-200 bg-blue-50/40 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase text-blue-900 mb-1">
              <Crosshair className="h-3.5 w-3.5 text-blue-600" /> Malware / Attacker Intent
            </div>
            <p className="text-slate-700 leading-relaxed">{event.detection.intent_summary}</p>
          </div>
          <div className="rounded-xl border border-red-200 bg-red-50/50 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase text-red-900 mb-1">
              <Flame className="h-3.5 w-3.5 text-red-600" /> Damage Assessment
            </div>
            <ul className="list-disc pl-4 space-y-1 text-red-950">
              {event.detection.damage_assessment.map((d, i) => (
                <li key={i}>{d}</li>
              ))}
            </ul>
          </div>
        </div>

        {/* Observed Kill-Chain Steps */}
        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
          <div className="text-[11px] font-bold uppercase text-slate-600 mb-2">
            Observed Kill-Chain Steps
          </div>
          <div className="space-y-2">
            {event.detection.kill_chain_steps.map((s) => (
              <div key={s.step_number} className="rounded-lg border border-slate-200 bg-white p-2.5">
                <div className="font-semibold text-slate-900">
                  Step {s.step_number} [{s.stage}]: {s.action}
                </div>
                <div className="mt-0.5 text-slate-600">{s.intent}</div>
                <div className="mt-1 font-mono text-[11px] text-blue-700 break-all">{s.evidence}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Containment + Raw SIEM Log */}
        <div className="mt-3 rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs">
          <div className="flex items-center gap-1.5 font-bold uppercase text-[11px] text-emerald-900 mb-1">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" /> Recommended Containment
          </div>
          <p className="text-emerald-950">{event.detection.recommended_mitigation}</p>
        </div>

        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-900 p-3.5 text-xs font-mono text-slate-200">
          <div className="flex items-center gap-1.5 text-[11px] uppercase text-slate-400 mb-1">
            <Terminal className="h-3.5 w-3.5 text-amber-400" /> Highlighted SIEM Log Line
          </div>
          <div className="break-all text-amber-200">{event.logging.raw_log}</div>
        </div>
      </div>
    </div>
  );
}
