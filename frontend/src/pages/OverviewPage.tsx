import React from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AlertTriangle, Crosshair, Database, FolderOpen, Layers, ShieldAlert } from "lucide-react";
import type { DashboardSummary } from "../types/api";
import { OriginBadge, SeverityBadge } from "../components/Badges";

interface OverviewPageProps {
  summary: DashboardSummary | null;
  onRefresh: () => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ summary, onRefresh }) => {
  if (!summary) {
    return <div className="text-slate-400">Loading SOC metrics...</div>;
  }

  const k = summary.kpis;
  const kpiCards = [
    { label: "Total Events", value: k.total_events, icon: Database, color: "text-sky-400" },
    { label: "Open Alerts", value: k.open_alerts, icon: AlertTriangle, color: "text-rose-400" },
    { label: "Correlated Chains", value: k.correlations, icon: Layers, color: "text-orange-400" },
    { label: "Open Cases", value: k.open_cases, icon: FolderOpen, color: "text-amber-400" },
    { label: "Active Rules", value: `${k.active_rules}/${k.total_rules}`, icon: ShieldAlert, color: "text-emerald-400" },
    { label: "Hunts Executed", value: k.hunts_executed, icon: Crosshair, color: "text-cyan-400" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">SOC Operations Overview</h2>
          <p className="text-sm text-slate-400">
            Real-time telemetry volume, active detections, risk posture, and data-origin provenance
          </p>
        </div>
        <button
          onClick={onRefresh}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 border border-slate-700"
        >
          Refresh Metrics
        </button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between"
            >
              <div className="flex items-center justify-between text-slate-400 text-xs mb-2">
                <span>{card.label}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-2xl font-bold text-white">{card.value}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">
            Telemetry &amp; Alert Timeline (UTC Hourly Buckets)
          </h3>
          <div className="h-64">
            {summary.timeline.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                Ingest telemetry or replay a dataset to populate the timeline.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={summary.timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      color: "#f8fafc",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="events"
                    stroke="#38bdf8"
                    fill="#0284c7"
                    fillOpacity={0.25}
                    name="Events"
                  />
                  <Area
                    type="monotone"
                    dataKey="alerts"
                    stroke="#f43f5e"
                    fill="#e11d48"
                    fillOpacity={0.25}
                    name="Alerts"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-3">Telemetry Provenance</h3>
            <div className="space-y-2">
              {Object.entries(summary.events_by_origin).length === 0 ? (
                <p className="text-xs text-slate-500">No telemetry ingested yet.</p>
              ) : (
                Object.entries(summary.events_by_origin).map(([origin, count]) => (
                  <div key={origin} className="flex items-center justify-between text-sm">
                    <OriginBadge origin={origin} />
                    <span className="font-mono text-slate-200">{count}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="border-t border-slate-800 pt-4">
            <h3 className="text-sm font-semibold text-slate-200 mb-3">Active Alerts by Severity</h3>
            <div className="space-y-2">
              {Object.entries(summary.alerts_by_severity).length === 0 ? (
                <p className="text-xs text-slate-500">No active alerts.</p>
              ) : (
                Object.entries(summary.alerts_by_severity).map(([sev, count]) => (
                  <div key={sev} className="flex items-center justify-between text-sm">
                    <SeverityBadge severity={sev} />
                    <span className="font-mono text-slate-200">{count}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Top Triggered Rules</h3>
          <div className="h-56">
            {summary.top_rules.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                No detections triggered yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.top_rules} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis
                    dataKey="rule_title"
                    type="category"
                    width={190}
                    stroke="#94a3b8"
                    tick={{ fontSize: 11 }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      color: "#f8fafc",
                    }}
                  />
                  <Bar dataKey="count" fill="#f97316" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Top Reporting Hosts</h3>
          <div className="space-y-3">
            {summary.top_hosts.length === 0 ? (
              <p className="text-sm text-slate-500">No host telemetry recorded yet.</p>
            ) : (
              summary.top_hosts.map((h) => (
                <div
                  key={h.hostname}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800"
                >
                  <span className="font-mono text-sm text-slate-200">{h.hostname}</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 font-mono">
                    {h.count} events
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
