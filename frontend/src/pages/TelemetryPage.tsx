import React, { useCallback, useEffect, useState } from "react";
import { Play, RefreshCw, Square, Upload } from "lucide-react";
import { api } from "../services/api";
import type { CanonicalEvent, CollectorStatus, DatasetInfo, IngestionBatch } from "../types/api";
import { OriginBadge, StatusBadge } from "../components/Badges";
import { formatUtc } from "../utils/format";

interface TelemetryPageProps {
  onDataChanged: () => void;
}

export const TelemetryPage: React.FC<TelemetryPageProps> = ({ onDataChanged }) => {
  const [collector, setCollector] = useState<CollectorStatus | null>(null);
  const [datasets, setDatasets] = useState<DatasetInfo[]>([]);
  const [batches, setBatches] = useState<IngestionBatch[]>([]);
  const [events, setEvents] = useState<CanonicalEvent[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<CanonicalEvent | null>(null);
  const [search, setSearch] = useState("");
  const [originFilter, setOriginFilter] = useState("");
  const [uploadOrigin, setUploadOrigin] = useState("replayed_dataset");
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    const [col, ds, b, ev] = await Promise.all([
      api.getCollectorStatus(),
      api.listDatasets(),
      api.listBatches(),
      api.listEvents({ search, data_origin: originFilter, limit: 80 }),
    ]);
    setCollector(col);
    setDatasets(ds);
    setBatches(b);
    setEvents(ev.items);
  }, [search, originFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleReplay = async (datasetName: string) => {
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.replayDataset(datasetName);
      setBanner(
        `Replayed ${datasetName}: ${res.batch.ingested_count} new events (${res.batch.duplicate_count} duplicates skipped), ${String(
          res.detection.alerts_generated ?? 0
        )} alerts generated.`
      );
      await loadAll();
      onDataChanged();
    } catch (err) {
      setBanner(`Error: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      const res = await api.uploadFile(file, uploadOrigin);
      setBanner(
        `Uploaded ${file.name}: ${res.batch.ingested_count} ingested, ${res.batch.error_count} parse errors, ${String(
          res.detection.alerts_generated ?? 0
        )} alerts.`
      );
      await loadAll();
      onDataChanged();
    } catch (err) {
      setBanner(`Upload failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handlePoll = async () => {
    setBusy(true);
    try {
      await api.pollCollectorsNow();
      setBanner("Completed live Windows Event Log poll cycle.");
      await loadAll();
      onDataChanged();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Telemetry Collectors &amp; Ingestion</h2>
        <p className="text-sm text-slate-400">
          Live Windows Event Log collection, offline EVTX/JSON/CSV import, and labeled dataset replay
        </p>
      </div>

      {banner && (
        <div className="p-3 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sm text-sky-200">
          {banner}
        </div>
      )}

      {/* Live Collector Health */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-white">Windows Live Collector Health</h3>
            <p className="text-xs text-slate-400">
              Channels requiring elevation transparently report <code className="text-amber-300">permission_denied</code>{" "}
              while accessible channels poll incrementally via EventRecordID checkpoints.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              disabled={busy}
              onClick={handlePoll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Poll Now
            </button>
            {collector?.running ? (
              <button
                onClick={async () => {
                  setCollector(await api.stopCollector());
                  onDataChanged();
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-medium text-white"
              >
                <Square className="w-3.5 h-3.5" /> Stop Loop
              </button>
            ) : (
              <button
                onClick={async () => {
                  setCollector(await api.startCollector());
                  onDataChanged();
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white"
              >
                <Play className="w-3.5 h-3.5" /> Start Loop
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Channel</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Checkpoint Record ID</th>
                <th className="py-2 pr-4">Ingested</th>
                <th className="py-2">Diagnostics</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {collector?.channels.map((ch) => (
                <tr key={ch.channel}>
                  <td className="py-2.5 pr-4 font-mono text-xs text-slate-200">{ch.channel}</td>
                  <td className="py-2.5 pr-4">
                    <StatusBadge status={ch.status} />
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-xs text-slate-300">{ch.last_record_id}</td>
                  <td className="py-2.5 pr-4 font-mono text-xs text-slate-300">{ch.events_ingested}</td>
                  <td className="py-2.5 text-xs text-slate-400">{ch.last_error || "Ready"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Offline Datasets & Upload */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Offline &amp; Synthetic Datasets</h3>
          <div className="space-y-3">
            {datasets.map((ds) => (
              <div
                key={ds.dataset_name}
                className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-start justify-between gap-3"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-sm text-white">{ds.title}</span>
                    <OriginBadge origin={ds.data_origin} />
                  </div>
                  <p className="text-xs text-slate-400">{ds.description}</p>
                  <p className="text-[11px] font-mono text-slate-500">{ds.dataset_name}</p>
                </div>
                <button
                  disabled={busy}
                  onClick={() => handleReplay(ds.dataset_name)}
                  className="shrink-0 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white"
                >
                  Replay
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <h3 className="text-base font-semibold text-white">Import EVTX / JSON / CSV</h3>
          <div className="flex flex-wrap items-center gap-3">
            <label className="text-xs text-slate-400">Provenance Origin:</label>
            <select
              value={uploadOrigin}
              onChange={(e) => setUploadOrigin(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="replayed_dataset">replayed_dataset</option>
              <option value="synthetic">synthetic</option>
            </select>
            <label className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>Select .evtx / .json / .csv</span>
              <input type="file" accept=".evtx,.json,.jsonl,.csv" className="hidden" onChange={handleUpload} />
            </label>
          </div>

          <div>
            <h4 className="text-xs uppercase text-slate-400 mb-2">Recent Ingestion Batches</h4>
            <div className="space-y-1.5 max-h-44 overflow-y-auto">
              {batches.slice(0, 8).map((b) => (
                <div
                  key={b.id}
                  className="flex items-center justify-between text-xs p-2 rounded bg-slate-950 border border-slate-800"
                >
                  <span className="font-mono text-slate-300 truncate max-w-[220px]">{b.source_name}</span>
                  <span className="text-slate-400">
                    +{b.ingested_count} | dup {b.duplicate_count} | err {b.error_count}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Normalized Event Explorer */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-semibold text-white">Normalized Event Explorer</h3>
          <div className="flex items-center gap-2">
            <select
              value={originFilter}
              onChange={(e) => setOriginFilter(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Origins</option>
              <option value="live_windows">live_windows</option>
              <option value="offline_evtx">offline_evtx</option>
              <option value="replayed_dataset">replayed_dataset</option>
              <option value="synthetic">synthetic</option>
            </select>
            <input
              type="text"
              placeholder="Search process, command, DNS..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 w-56"
            />
            <button
              onClick={() => void loadAll()}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white"
            >
              Filter
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
              <tr>
                <th className="py-2 pr-3">Timestamp (UTC)</th>
                <th className="py-2 pr-3">Source / EID</th>
                <th className="py-2 pr-3">Host / User</th>
                <th className="py-2 pr-3">Process / Artifact</th>
                <th className="py-2">Origin</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.map((ev) => (
                <tr
                  key={ev.event_uid}
                  onClick={() => setSelectedEvent(ev)}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">
                    {formatUtc(ev.timestamp)}
                  </td>
                  <td className="py-2 pr-3 font-mono text-sky-300">
                    {ev.source} #{ev.event_id}
                  </td>
                  <td className="py-2 pr-3 text-slate-200">
                    {ev.hostname} {ev.username ? `(${ev.username})` : ""}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400 truncate max-w-md">
                    {ev.command_line || ev.dns_query || ev.registry_path || ev.file_path || ev.process_name || "—"}
                  </td>
                  <td className="py-2">
                    <OriginBadge origin={ev.data_origin} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {selectedEvent && (
          <div className="p-4 rounded-lg bg-slate-950 border border-slate-700 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-sky-400">
                Event UID: {selectedEvent.event_uid}
              </span>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-xs text-slate-400 hover:text-white"
              >
                Close Raw View
              </button>
            </div>
            <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
              {JSON.stringify(selectedEvent, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
};
