import React, { useCallback, useEffect, useState } from "react";
import { Play, Plus, ShieldCheck } from "lucide-react";
import { api } from "../services/api";
import type { DetectionRule, TuningRule } from "../types/api";
import { SeverityBadge } from "../components/Badges";

interface RulesPageProps {
  onDataChanged: () => void;
}

export const RulesPage: React.FC<RulesPageProps> = ({ onDataChanged }) => {
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [tuning, setTuning] = useState<TuningRule[]>([]);
  const [compat, setCompat] = useState<Record<string, unknown> | null>(null);
  const [selectedRule, setSelectedRule] = useState<DetectionRule | null>(null);
  const [scanMsg, setScanMsg] = useState<string | null>(null);

  const [tuneName, setTuneName] = useState("");
  const [tuneRuleId, setTuneRuleId] = useState("*");
  const [tuneField, setTuneField] = useState("username");
  const [tuneValue, setTuneValue] = useState("");
  const [tuneReason, setTuneReason] = useState("");

  const loadAll = useCallback(async () => {
    const [r, t, c] = await Promise.all([
      api.listRules(),
      api.listTuning(),
      api.getCompatibility(),
    ]);
    setRules(r);
    setTuning(t);
    setCompat(c);
    setSelectedRule((prev) => prev || r[0] || null);
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const toggle = async (rule: DetectionRule) => {
    const updated = await api.toggleRule(rule.rule_id, !rule.enabled);
    setRules((prev) => prev.map((r) => (r.rule_id === updated.rule_id ? updated : r)));
    if (selectedRule?.rule_id === updated.rule_id) setSelectedRule(updated);
    onDataChanged();
  };

  const runScan = async () => {
    const res = await api.runRules();
    setScanMsg(
      `Evaluated ${String(res.events_evaluated)} events across ${String(
        res.rules_evaluated
      )} rules: +${String(res.alerts_generated)} new alerts (${String(
        res.alerts_suppressed
      )} tuned), ${String(res.correlations_created)} new correlations.`
    );
    await loadAll();
    onDataChanged();
  };

  const handleCreateTuning = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tuneName || !tuneValue || !tuneReason) return;
    await api.createTuning({
      name: tuneName,
      target_rule_id: tuneRuleId,
      reason: tuneReason,
      conditions: { [tuneField]: tuneValue },
    });
    setTuneName("");
    setTuneValue("");
    setTuneReason("");
    await loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white">Detection Engineering &amp; Sigma Library</h2>
          <p className="text-sm text-slate-400">
            Auditable Sigma-style YAML rules, pySigma validation, investigation playbooks, and false-positive tuning
          </p>
        </div>
        <button
          onClick={runScan}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white"
        >
          <Play className="w-3.5 h-3.5" /> Run Rules Against Stored Events
        </button>
      </div>

      {scanMsg && (
        <div className="p-3 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sm text-sky-200">
          {scanMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Rule List */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Detection Rules ({rules.length})</h3>
          <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
                <tr>
                  <th className="py-2 pr-3">Rule</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">MITRE</th>
                  <th className="py-2 pr-3">Hits</th>
                  <th className="py-2">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {rules.map((r) => (
                  <tr
                    key={r.rule_id}
                    onClick={() => setSelectedRule(r)}
                    className={`cursor-pointer hover:bg-slate-800/50 ${
                      selectedRule?.rule_id === r.rule_id ? "bg-slate-800/70" : ""
                    }`}
                  >
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-200">{r.title}</div>
                      <div className="font-mono text-[11px] text-slate-500">{r.rule_id}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-sky-300">
                      {r.mitre_techniques.join(", ") || "—"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{r.hit_count}</td>
                    <td className="py-2.5">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          void toggle(r);
                        }}
                        className={`px-2 py-1 rounded text-[11px] font-medium ${
                          r.enabled
                            ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                            : "bg-slate-800 text-slate-400 border border-slate-700"
                        }`}
                      >
                        {r.enabled ? "Enabled" : "Disabled"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Rule Detail */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          {selectedRule && (
            <>
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <SeverityBadge severity={selectedRule.severity} />
                  <span className="font-mono text-xs text-slate-400">v{selectedRule.version}</span>
                </div>
                <h4 className="text-base font-bold text-white pt-1">{selectedRule.title}</h4>
                <p className="text-xs text-slate-400">{selectedRule.description}</p>
              </div>

              <div>
                <h5 className="text-xs uppercase text-slate-400 mb-1">False Positive Scenarios</h5>
                <ul className="list-disc pl-4 text-xs text-slate-300 space-y-1">
                  {selectedRule.false_positives.map((fp, i) => (
                    <li key={i}>{fp}</li>
                  ))}
                </ul>
              </div>

              <div>
                <h5 className="text-xs uppercase text-slate-400 mb-1">Investigation Procedure</h5>
                <ol className="list-decimal pl-4 text-xs text-slate-300 space-y-1">
                  {selectedRule.investigation_steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              {selectedRule.raw_yaml && (
                <div>
                  <h5 className="text-xs uppercase text-slate-400 mb-1">Sigma YAML Definition</h5>
                  <pre className="text-[11px] font-mono bg-slate-950 p-2.5 rounded border border-slate-800 overflow-x-auto max-h-48 text-slate-300">
                    {selectedRule.raw_yaml}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Tuning & Compatibility */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-teal-400" />
            <h3 className="text-base font-semibold text-white">Detection Tuning &amp; Allowlists</h3>
          </div>
          <div className="space-y-2 max-h-44 overflow-y-auto">
            {tuning.map((t) => (
              <div key={t.tuning_id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-white">{t.name}</span>
                  <span className="font-mono text-teal-300">hits: {t.match_count}</span>
                </div>
                <div className="text-slate-400 mt-0.5">{t.reason}</div>
                <div className="font-mono text-[11px] text-slate-500 mt-1">
                  target={t.target_rule_id} | {JSON.stringify(t.conditions)}
                </div>
              </div>
            ))}
          </div>

          <form onSubmit={handleCreateTuning} className="space-y-2 pt-2 border-t border-slate-800">
            <div className="text-xs font-semibold text-slate-300">Add Tuning Rule</div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={tuneName}
                onChange={(e) => setTuneName(e.target.value)}
                placeholder="Allowlist name"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
              />
              <input
                value={tuneRuleId}
                onChange={(e) => setTuneRuleId(e.target.value)}
                placeholder="Target rule ID or *"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
              />
              <input
                value={tuneField}
                onChange={(e) => setTuneField(e.target.value)}
                placeholder="Field (e.g. username)"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
              />
              <input
                value={tuneValue}
                onChange={(e) => setTuneValue(e.target.value)}
                placeholder="Value / wildcard"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
              />
            </div>
            <div className="flex gap-2">
              <input
                value={tuneReason}
                onChange={(e) => setTuneReason(e.target.value)}
                placeholder="Justification for suppression"
                className="flex-1 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-teal-600 hover:bg-teal-500 text-xs text-white font-medium"
              >
                <Plus className="w-3.5 h-3.5" /> Add
              </button>
            </div>
          </form>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Sigma Compatibility Matrix</h3>
          {compat && (
            <div className="space-y-3 text-xs">
              <div>
                <div className="font-semibold text-emerald-400 mb-1">Supported Features</div>
                <ul className="list-disc pl-4 text-slate-300 space-y-0.5">
                  {(compat.supported_features as string[]).map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="font-semibold text-rose-400 mb-1">
                  Unsupported (Explicitly Rejected on Validation)
                </div>
                <ul className="list-disc pl-4 text-slate-400 space-y-0.5">
                  {(compat.unsupported_features_rejected_explicitly as string[]).map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
