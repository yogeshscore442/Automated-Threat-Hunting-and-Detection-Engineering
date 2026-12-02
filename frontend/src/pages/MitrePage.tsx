import React, { useEffect, useState } from "react";
import { api } from "../services/api";
import type { MitreMatrixResponse } from "../types/api";

export const MitrePage: React.FC = () => {
  const [matrix, setMatrix] = useState<MitreMatrixResponse | null>(null);

  useEffect(() => {
    void api.getMitreMatrix().then(setMatrix);
  }, []);

  if (!matrix) return <div className="text-slate-400">Loading MITRE ATT&amp;CK matrix...</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">MITRE ATT&amp;CK Coverage Matrix</h2>
          <p className="text-sm text-slate-400">
            Detection coverage across Enterprise tactics and active observed technique hits
          </p>
        </div>
        <div className="flex gap-4 text-xs">
          <div className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800">
            <span className="text-slate-400">Covered Techniques: </span>
            <span className="font-bold text-emerald-400">
              {matrix.summary.covered_techniques}/{matrix.summary.total_catalog_techniques} (
              {matrix.summary.coverage_percent}%)
            </span>
          </div>
          <div className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800">
            <span className="text-slate-400">Mapped Alerts: </span>
            <span className="font-bold text-rose-400">{matrix.summary.total_active_alerts_mapped}</span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {matrix.tactic_order
          .filter((tac) => (matrix.columns[tac] || []).length > 0)
          .map((tactic) => (
            <div key={tactic} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-2">
                {tactic.replace("-", " ")}
              </h3>
              <div className="space-y-2.5">
                {(matrix.columns[tactic] || []).map((tech) => (
                  <div
                    key={tech.technique_id}
                    className={`p-3 rounded-lg border text-xs space-y-1 ${
                      tech.alert_count > 0
                        ? "bg-rose-950/30 border-rose-500/40"
                        : tech.covered
                        ? "bg-emerald-950/20 border-emerald-500/30"
                        : "bg-slate-950 border-slate-800"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-white">{tech.technique_id}</span>
                      <div className="flex gap-1.5 font-mono text-[11px]">
                        <span className="text-emerald-300">{tech.rule_count} rules</span>
                        {tech.alert_count > 0 && (
                          <span className="text-rose-300 font-bold">· {tech.alert_count} hits</span>
                        )}
                      </div>
                    </div>
                    <div className="font-medium text-slate-200">{tech.name}</div>
                    <div className="text-[11px] text-slate-400">{tech.description}</div>
                  </div>
                ))}
              </div>
            </div>
          ))}
      </div>
    </div>
  );
};
