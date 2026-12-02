import React from "react";
import { originBadgeClass, severityBadgeClass } from "../utils/format";

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 text-xs font-semibold uppercase rounded border ${severityBadgeClass(
      severity
    )}`}
  >
    {severity}
  </span>
);

export const OriginBadge: React.FC<{ origin: string }> = ({ origin }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${originBadgeClass(
      origin
    )}`}
  >
    {origin.replace("_", " ")}
  </span>
);

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    open: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    investigating: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    in_progress: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    true_positive: "bg-red-500/20 text-red-300 border-red-500/40",
    false_positive: "bg-slate-500/20 text-slate-300 border-slate-500/40",
    benign_admin: "bg-teal-500/20 text-teal-300 border-teal-500/40",
    contained: "bg-sky-500/20 text-sky-300 border-sky-500/40",
    closed: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
    healthy: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
    permission_denied: "bg-amber-500/20 text-amber-300 border-amber-500/40",
    unavailable: "bg-slate-500/20 text-slate-300 border-slate-500/40",
    error: "bg-rose-500/20 text-rose-300 border-rose-500/40",
    idle: "bg-slate-600/20 text-slate-300 border-slate-600/40",
    stopped: "bg-slate-600/20 text-slate-300 border-slate-600/40",
  };
  const cls = map[status] ?? "bg-slate-500/20 text-slate-300 border-slate-500/40";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${cls}`}>
      {status}
    </span>
  );
};
