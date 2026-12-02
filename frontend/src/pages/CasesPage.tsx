import React, { useCallback, useEffect, useState } from "react";
import { Download, FileText, Plus } from "lucide-react";
import { api } from "../services/api";
import type { InvestigationCase, ReportRecord } from "../types/api";
import { OriginBadge, SeverityBadge, StatusBadge } from "../components/Badges";
import { formatUtc } from "../utils/format";

export const CasesPage: React.FC = () => {
  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [selected, setSelected] = useState<InvestigationCase | null>(null);
  const [note, setNote] = useState("");
  const [conclusion, setConclusion] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    const [c, r] = await Promise.all([api.listCases(), api.listReports()]);
    setCases(c);
    setReports(r);
    setSelected((prev) => {
      if (prev) return c.find((x) => x.id === prev.id) || c[0] || null;
      return c[0] || null;
    });
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const created = await api.createCase({
      title: newTitle,
      description: "Analyst-initiated threat hunting investigation.",
      severity: "medium",
    });
    setNewTitle("");
    setSelected(created);
    await loadAll();
  };

  const handleAddNote = async () => {
    if (!selected || !note.trim()) return;
    await api.addCaseNote(selected.id, note);
    setNote("");
    await loadAll();
  };

  const handleSaveConclusion = async (status?: string) => {
    if (!selected) return;
    await api.updateCase(selected.id, { conclusion, status });
    setMsg("Case updated.");
    await loadAll();
  };

  const handleReport = async (fmt: "markdown" | "html" | "json") => {
    if (!selected) return;
    const rpt = await api.generateReport(selected.id, fmt);
    setMsg(`Generated ${fmt.toUpperCase()} report ${rpt.report_uid}`);
    await loadAll();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Investigation Cases, Timelines &amp; Reports</h2>
        <p className="text-sm text-slate-400">
          Chronological attack timelines, analyst findings, and evidence-based Markdown / HTML / JSON exports
        </p>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-200">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <form onSubmit={handleCreate} className="flex gap-2">
            <input
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="New investigation title..."
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs text-white font-medium"
            >
              <Plus className="w-3.5 h-3.5" /> Case
            </button>
          </form>

          <div className="space-y-2 max-h-[500px] overflow-y-auto">
            {cases.length === 0 ? (
              <p className="text-xs text-slate-500">No investigation cases yet. Open one from Alerts or create one above.</p>
            ) : (
              cases.map((c) => (
                <div
                  key={c.id}
                  onClick={() => {
                    setSelected(c);
                    setConclusion(c.conclusion || "");
                  }}
                  className={`p-3 rounded-lg border cursor-pointer space-y-1.5 ${
                    selected?.id === c.id
                      ? "bg-slate-800/80 border-sky-500/40"
                      : "bg-slate-950 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] text-sky-400">{c.case_uid}</span>
                    <StatusBadge status={c.status} />
                  </div>
                  <div className="text-sm font-medium text-white">{c.title}</div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <SeverityBadge severity={c.severity} />
                    <span>{c.timeline_entries.length} timeline events</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Case Workspace */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
          {!selected ? (
            <div className="text-sm text-slate-500">Select a case to view its investigation timeline and generate reports.</div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-sky-400">{selected.case_uid}</span>
                    <SeverityBadge severity={selected.severity} />
                    <StatusBadge status={selected.status} />
                    <span className="font-mono text-xs text-orange-300">Risk {selected.risk_score}/100</span>
                  </div>
                  <h3 className="text-lg font-bold text-white mt-1">{selected.title}</h3>
                  <p className="text-xs text-slate-400 mt-1">{selected.description}</p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {(["markdown", "html", "json"] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => handleReport(fmt)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-white"
                    >
                      <FileText className="w-3.5 h-3.5 text-sky-400" /> Export {fmt.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>

              {/* Chronological Timeline */}
              <div>
                <h4 className="text-sm font-semibold text-white mb-3">
                  Chronological Investigation Timeline ({selected.timeline_entries.length})
                </h4>
                <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                  {selected.timeline_entries.map((t) => (
                    <div key={t.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-sky-300">{formatUtc(t.event_time)}</span>
                        <div className="flex items-center gap-1.5">
                          {t.mitre_technique && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-[11px] text-amber-300">
                              {t.mitre_technique}
                            </span>
                          )}
                          <OriginBadge origin={t.data_origin} />
                        </div>
                      </div>
                      <div className="font-semibold text-slate-200">{t.title}</div>
                      <div className="font-mono text-[11px] text-slate-400 break-all">{t.details}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Conclusion & Notes */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
                <div className="space-y-2">
                  <label className="text-xs font-semibold text-slate-300">Investigation Conclusion</label>
                  <textarea
                    rows={3}
                    value={conclusion}
                    onChange={(e) => setConclusion(e.target.value)}
                    placeholder="Document root cause, blast radius, and containment actions..."
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-xs text-slate-200"
                  />
                  <div className="flex gap-2">
                    <button
                      onClick={() => handleSaveConclusion("in_progress")}
                      className="px-3 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-xs text-white"
                    >
                      Save Conclusion
                    </button>
                    <button
                      onClick={() => handleSaveConclusion("closed")}
                      className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs text-white"
                    >
                      Close Case
                    </button>
                  </div>
                </div>

                <div className="space-y-2">
                  <label className="text-xs font-semibold text-slate-300">
                    Analyst Notes ({selected.notes.length})
                  </label>
                  <div className="space-y-1.5 max-h-24 overflow-y-auto">
                    {selected.notes.map((n) => (
                      <div key={n.id} className="text-xs p-2 rounded bg-slate-950 border border-slate-800 text-slate-300">
                        <span className="text-slate-500">{formatUtc(n.created_at)}: </span>
                        {n.content}
                      </div>
                    ))}
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      placeholder="Add timestamped analyst note..."
                      className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
                    />
                    <button
                      onClick={handleAddNote}
                      className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-white"
                    >
                      Add
                    </button>
                  </div>
                </div>
              </div>

              {/* Generated Reports List */}
              {reports.filter((r) => r.case_id === selected.id).length > 0 && (
                <div className="pt-2 border-t border-slate-800">
                  <h4 className="text-xs uppercase text-slate-400 mb-2">Exported Reports</h4>
                  <div className="space-y-1.5">
                    {reports
                      .filter((r) => r.case_id === selected.id)
                      .map((r) => (
                        <div
                          key={r.report_uid}
                          className="flex items-center justify-between text-xs p-2.5 rounded bg-slate-950 border border-slate-800"
                        >
                          <span className="font-mono text-slate-200">
                            {r.report_uid} ({r.report_format.toUpperCase()})
                          </span>
                          <a
                            href={`/api/reports/${encodeURIComponent(r.report_uid)}/download`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                          >
                            <Download className="w-3.5 h-3.5" /> Download
                          </a>
                        </div>
                      ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
