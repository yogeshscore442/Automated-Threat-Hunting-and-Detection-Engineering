import React from "react";
import {
  Activity,
  AlertTriangle,
  Crosshair,
  Database,
  FileText,
  Grid,
  Shield,
  ShieldCheck,
} from "lucide-react";
import type { HealthResponse } from "../types/api";

export type NavTab =
  | "overview"
  | "telemetry"
  | "alerts"
  | "rules"
  | "hunting"
  | "cases"
  | "mitre";

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  health: HealthResponse | null;
  children: React.ReactNode;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "overview", label: "SOC Overview", icon: Activity },
  { id: "telemetry", label: "Telemetry & Collectors", icon: Database },
  { id: "alerts", label: "Alerts & Correlations", icon: AlertTriangle },
  { id: "rules", label: "Detection Engineering", icon: ShieldCheck },
  { id: "hunting", label: "Threat Hunting", icon: Crosshair },
  { id: "cases", label: "Cases & Reports", icon: FileText },
  { id: "mitre", label: "MITRE ATT&CK", icon: Grid },
];

export const Layout: React.FC<LayoutProps> = ({ activeTab, onSelectTab, health, children }) => {
  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-slate-900/70 flex flex-col">
        <div className="p-5 border-b border-slate-800 flex items-center gap-3">
          <div className="p-2 rounded-lg bg-sky-500/15 border border-sky-500/30">
            <Shield className="w-6 h-6 text-sky-400" />
          </div>
          <div>
            <h1 className="font-bold text-base tracking-tight text-white">ThreatHunt-X</h1>
            <p className="text-xs text-slate-400">SOC &amp; Detection Platform</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    : "text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs space-y-1.5 bg-slate-950/50">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">API Status</span>
            <span className={health ? "text-emerald-400 font-medium" : "text-rose-400"}>
              {health ? `Online :${health.port}` : "Disconnected"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Elevation</span>
            <span className="text-slate-300">
              {health?.is_admin ? "Administrator" : "Standard User"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Live Collector</span>
            <span className={health?.collector_running ? "text-emerald-400" : "text-slate-400"}>
              {health?.collector_running ? "Running" : "Standby"}
            </span>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto p-6">{children}</main>
    </div>
  );
};
