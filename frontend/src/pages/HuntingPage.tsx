import React, { useEffect, useState } from "react";
import { Crosshair, Play } from "lucide-react";
import { api } from "../services/api";
import type { HuntExecution, HuntHypothesis, HuntResult } from "../types/api";
import { OriginBadge } from "../components/Badges";
import { formatUtc } from "../utils/format";

export const HuntingPage: React.FC = () => {
  const [hypotheses, setHypotheses] = useState<HuntHypothesis[]>([]);
  const [history, setHistory] = useState<HuntExecution[]>([]);
  const [result, setResult] = useState<HuntResult | null>(null);

  const [hostname, setHostname] = useState("");
  const [username, setUsername] = useState("");
  const [eventId, setEventId] = useState("");
  const [processName, setProcessName] = useState("");
  const [parentProcess, setParentProcess] = useState("");
  const [fileHash, setFileHash] = useState("");
  const [dnsQuery, setDnsQuery] = useState("");
  const [destIp, setDestIp] = useState("");
  const [cmdContains, setCmdContains] = useState("");
  const [mitreTech, setMitreTech] = useState("");

  const loadMeta = async () => {
    const [h, hist] = await Promise.all([api.listHypotheses(), api.listHuntHistory()]);
    setHypotheses(h);
    setHistory(hist);
  };

  useEffect(() => {
    void loadMeta();
  }, []);

  const runHyp = async (id: string) => {
    const res = await api.runHypothesis(id);
    setResult(res);
    await loadMeta();
  };

  const runCustomHunt = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload: Record<string, unknown> = { title: "Custom Analyst Hunt" };
    if (hostname) payload.hostname = hostname;
    if (username) payload.username = username;
    if (eventId) payload.event_id = Number(eventId);
    if (processName) payload.process_name = processName;
    if (parentProcess) payload.parent_process_name = parentProcess;
    if (fileHash) payload.file_hash = fileHash;
    if (dnsQuery) payload.dns_query = dnsQuery;
    if (destIp) payload.destination_ip = destIp;
    if (cmdContains) payload.command_line_contains = cmdContains;
    if (mitreTech) payload.mitre_technique = mitreTech;
    const res = await api.runHuntQuery(payload);
    setResult(res);
    await loadMeta();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Proactive Threat Hunting Engine</h2>
        <p className="text-sm text-slate-400">
          Parameterized historical telemetry hunting and 10 documented blue-team hunting hypotheses
        </p>
      </div>

      {/* Custom Query Builder */}
      <form
        onSubmit={runCustomHunt}
        className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Crosshair className="w-4 h-4 text-cyan-400" />
            <h3 className="text-base font-semibold text-white">Structured Hunt Query Builder</h3>
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white"
          >
            <Play className="w-3.5 h-3.5" /> Execute Safe Hunt
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={eventId} onChange={(e) => setEventId(e.target.value)} placeholder="Event ID (e.g. 4104)" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={processName} onChange={(e) => setProcessName(e.target.value)} placeholder="Process Name" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={parentProcess} onChange={(e) => setParentProcess(e.target.value)} placeholder="Parent Process" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={fileHash} onChange={(e) => setFileHash(e.target.value)} placeholder="SHA256 / MD5 Hash" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={dnsQuery} onChange={(e) => setDnsQuery(e.target.value)} placeholder="DNS Query" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={destIp} onChange={(e) => setDestIp(e.target.value)} placeholder="Destination IP" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={cmdContains} onChange={(e) => setCmdContains(e.target.value)} placeholder="Command Line Contains" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
          <input value={mitreTech} onChange={(e) => setMitreTech(e.target.value)} placeholder="MITRE ID (e.g. T1059.001)" className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200" />
        </div>
      </form>

      {/* Hunt Results */}
      {result && (
        <div className="bg-slate-900 border border-cyan-500/30 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">
              Hunt Results ({result.matched_count} events) —{" "}
              <span className="font-mono text-xs text-cyan-300">{result.hunt_uid}</span>
            </h3>
            <span className="text-xs text-slate-400">{formatUtc(result.executed_at)}</span>
          </div>
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Time (UTC)</th>
                  <th className="py-2 pr-3">Host</th>
                  <th className="py-2 pr-3">Source / EID</th>
                  <th className="py-2 pr-3">User / Process</th>
                  <th className="py-2 pr-3">Details</th>
                  <th className="py-2">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {result.events.map((ev) => (
                  <tr key={ev.event_uid}>
                    <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">
                      {formatUtc(ev.timestamp)}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-200">{ev.hostname}</td>
                    <td className="py-2 pr-3 text-sky-300 font-mono">
                      {ev.source} #{ev.event_id}
                    </td>
                    <td className="py-2 pr-3 text-slate-300">
                      {ev.username || "—"} / {ev.process_name || "—"}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-400 truncate max-w-md">
                      {ev.command_line || ev.dns_query || ev.registry_path || ev.file_path || "—"}
                    </td>
                    <td className="py-2">
                      <OriginBadge origin={ev.data_origin} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Prebuilt Hypotheses */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <h3 className="text-base font-semibold text-white">Prebuilt Hunting Hypotheses ({hypotheses.length})</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {hypotheses.map((h) => (
            <div key={h.hypothesis_id} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h4 className="font-semibold text-sm text-white">{h.title}</h4>
                  <p className="text-xs text-slate-400 mt-1">{h.description}</p>
                </div>
                <button
                  onClick={() => runHyp(h.hypothesis_id)}
                  className="shrink-0 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white"
                >
                  Run Hunt
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {h.mitre_techniques.map((t) => (
                  <span key={t} className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-sky-300">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* History */}
      {history.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white">Recent Hunt Execution Audit Log</h3>
          <div className="space-y-1.5">
            {history.slice(0, 8).map((item) => (
              <div key={item.hunt_uid} className="flex items-center justify-between text-xs p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-200">{item.title}</span>
                <span className="font-mono text-slate-400">
                  {item.matched_count} matches · {formatUtc(item.executed_at)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
