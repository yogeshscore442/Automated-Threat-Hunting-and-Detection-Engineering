import React, { useCallback, useEffect, useState } from "react";
import { FolderPlus, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import type { CorrelationIncident, DetectionAlert } from "../types/api";
import { OriginBadge, SeverityBadge, StatusBadge } from "../components/Badges";
import { formatUtc } from "../utils/format";

interface AlertsPageProps {
  onDataChanged: () => void;
  onCaseCreated: () => void;
}

export const AlertsPage: React.FC<AlertsPageProps> = ({ onDataChanged, onCaseCreated }) => {
  const [alerts, setAlerts] = useState<DetectionAlert[]>([]);
  const [correlations, setCorrelations] = useState<CorrelationIncident[]>([]);
  const [selected, setSelected] = useState<DetectionAlert | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [noteInput, setNoteInput] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    const [a, c] = await Promise.all([
      api.listAlerts({
        status: statusFilter || undefined,
        suppressed: showSuppressed ? undefined : false,
      }),
      api.listCorrelations(),
    ]);
    setAlerts(a);
    setCorrelations(c);
  }, [statusFilter, showSuppressed]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const triageAlert = async (alertUid: string, status: string) => {
    const updated = await api.updateAlert(alertUid, {
      status,
      analyst_notes: noteInput || undefined,
    });
    setSelected(updated);
    await loadData();
    onDataChanged();
  };

  const openCaseFromCorrelation = async (corr: CorrelationIncident) => {
    const created = await api.createCase({
      title: corr.title,
      description: corr.description,
      severity: corr.severity === "informational" ? "medium" : corr.severity,
      correlation_uid: corr.correlation_uid,
    });
    setMsg(`Created case ${created.case_uid} with chronological timeline.`);
    onDataChanged();
    onCaseCreated();
  };

  const openCaseFromAlert = async (alert: DetectionAlert) => {
    const created = await api.createCase({
      title: `Investigation: ${alert.rule_title} (${alert.hostname})`,
      description: alert.summary,
      severity: alert.severity === "informational" ? "medium" : alert.severity,
      alert_uids: [alert.alert_uid],
    });
    setMsg(`Created case ${created.case_uid} from alert ${alert.alert_uid}.`);
    onDataChanged();
    onCaseCreated();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Alerts &amp; Multi-Stage Correlations</h2>
        <p className="text-sm text-slate-400">
          Explainable risk scoring, correlated attack chains, and analyst triage workflow
        </p>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-200">
          {msg}
        </div>
      )}

      {/* Correlated Attack Chains */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-orange-400" />
          <h3 className="text-base font-semibold text-white">Correlated Incident Chains</h3>
        </div>
        {correlations.length === 0 ? (
          <p className="text-sm text-slate-500">
            No multi-stage correlations detected yet. Replay the synthetic APT intrusion chain to inspect correlated kill-chain stages.
          </p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {correlations.map((c) => (
              <div
                key={c.correlation_uid}
                className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={c.severity} />
                      <span className="text-xs font-mono text-orange-300">
                        Risk {c.risk_score}/100
                      </span>
                      <OriginBadge origin={c.data_origin} />
                    </div>
                    <h4 className="font-semibold text-sm text-white mt-1.5">{c.title}</h4>
                  </div>
                  <button
                    onClick={() => openCaseFromCorrelation(c)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white shrink-0"
                  >
                    <FolderPlus className="w-3.5 h-3.5" /> Open Case
                  </button>
                </div>
                <p className="text-xs text-slate-400">{c.description}</p>
                <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
                  {c.mitre_techniques.map((t) => (
                    <span
                      key={t}
                      className="px-1.5 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700"
                    >
                      {t}
                    </span>
                  ))}
                  <span className="text-slate-500 ml-auto">
                    {c.alert_uids.length} linked alerts
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Alert Table + Risk Breakdown Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold text-white">Detection Alerts ({alerts.length})</h3>
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={showSuppressed}
                  onChange={(e) => setShowSuppressed(e.target.checked)}
                />
                Show Tuned / Suppressed
              </label>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Statuses</option>
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="true_positive">True Positive</option>
                <option value="false_positive">False Positive</option>
                <option value="benign_admin">Benign Admin</option>
                <option value="closed">Closed</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
                <tr>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Rule</th>
                  <th className="py-2 pr-3">Host / User</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {alerts.map((a) => (
                  <tr
                    key={a.alert_uid}
                    onClick={() => {
                      setSelected(a);
                      setNoteInput(a.analyst_notes || "");
                    }}
                    className={`cursor-pointer hover:bg-slate-800/60 ${
                      selected?.alert_uid === a.alert_uid ? "bg-slate-800/80" : ""
                    }`}
                  >
                    <td className="py-2.5 pr-3 font-mono font-bold text-orange-300">
                      {a.risk_score}
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-medium text-slate-200">{a.rule_title}</td>
                    <td className="py-2.5 pr-3 text-slate-300">
                      {a.hostname} {a.username ? `(${a.username})` : ""}
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={a.status} />
                    </td>
                    <td className="py-2.5">
                      <OriginBadge origin={a.data_origin} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected Alert Inspector */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          {!selected ? (
            <div className="text-sm text-slate-500">
              Select an alert to inspect its explainable risk breakdown, matched telemetry fields, and triage actions.
            </div>
          ) : (
            <>
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <SeverityBadge severity={selected.severity} />
                  <span className="font-mono text-xs text-slate-400">
                    {formatUtc(selected.event_timestamp)}
                  </span>
                </div>
                <h4 className="text-base font-bold text-white pt-1">{selected.rule_title}</h4>
                <p className="text-xs text-slate-400">{selected.summary}</p>
              </div>

              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200">Explainable Risk Breakdown</span>
                  <span className="font-mono font-bold text-orange-300">
                    {selected.risk_score} / 100
                  </span>
                </div>
                <div className="space-y-1.5">
                  {selected.risk_breakdown?.factors?.map((f, idx) => (
                    <div key={idx} className="flex items-start justify-between text-[11px] gap-2">
                      <div>
                        <div className="text-slate-300">{f.factor}</div>
                        <div className="text-slate-500">{f.detail}</div>
                      </div>
                      <span
                        className={`font-mono shrink-0 ${
                          f.value >= 0 ? "text-amber-300" : "text-emerald-300"
                        }`}
                      >
                        {f.value >= 0 ? `+${f.value}` : f.value}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h5 className="text-xs uppercase text-slate-400 mb-1">Matched Evidence</h5>
                <pre className="text-[11px] font-mono bg-slate-950 p-2.5 rounded border border-slate-800 overflow-x-auto max-h-36 text-slate-300">
                  {JSON.stringify(selected.matched_fields, null, 2)}
                </pre>
              </div>

              <div className="space-y-2">
                <label className="text-xs text-slate-400">Analyst Notes</label>
                <textarea
                  rows={2}
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-xs text-slate-200"
                  placeholder="Record verification evidence..."
                />
                <div className="grid grid-cols-2 gap-2">
                  <button
                    onClick={() => triageAlert(selected.alert_uid, "true_positive")}
                    className="px-2.5 py-1.5 rounded bg-rose-600/80 hover:bg-rose-600 text-xs text-white font-medium"
                  >
                    Mark True Positive
                  </button>
                  <button
                    onClick={() => triageAlert(selected.alert_uid, "false_positive")}
                    className="px-2.5 py-1.5 rounded bg-slate-700 hover:bg-slate-600 text-xs text-white font-medium"
                  >
                    Mark False Positive
                  </button>
                  <button
                    onClick={() => triageAlert(selected.alert_uid, "benign_admin")}
                    className="px-2.5 py-1.5 rounded bg-teal-700/80 hover:bg-teal-700 text-xs text-white font-medium"
                  >
                    Benign Admin
                  </button>
                  <button
                    onClick={() => openCaseFromAlert(selected)}
                    className="px-2.5 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-xs text-white font-medium"
                  >
                    Open Case
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
