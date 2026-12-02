import type {
  CanonicalEvent,
  CollectorStatus,
  CorrelationIncident,
  DashboardSummary,
  DatasetInfo,
  DetectionAlert,
  DetectionRule,
  HealthResponse,
  HuntExecution,
  HuntHypothesis,
  HuntResult,
  IngestionBatch,
  InvestigationCase,
  MitreMatrixResponse,
  ReportRecord,
  TuningRule,
} from "../types/api";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const errBody = await res.text();
    throw new Error(errBody || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => request<HealthResponse>("/api/health"),
  getDashboard: () => request<DashboardSummary>("/api/dashboard/summary"),

  // Collectors & Ingestion
  getCollectorStatus: () => request<CollectorStatus>("/api/collectors/status"),
  startCollector: () => request<CollectorStatus>("/api/collectors/start", { method: "POST" }),
  stopCollector: () => request<CollectorStatus>("/api/collectors/stop", { method: "POST" }),
  pollCollectorsNow: () =>
    request<{ poll_results: Record<string, unknown>; collector: CollectorStatus }>(
      "/api/collectors/poll",
      { method: "POST" }
    ),
  listDatasets: () => request<DatasetInfo[]>("/api/ingestion/datasets"),
  replayDataset: (dataset_name: string) =>
    request<{ batch: IngestionBatch; detection: Record<string, unknown> }>(
      "/api/ingestion/replay",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dataset_name, run_detection: true, run_correlation: true }),
      }
    ),
  uploadFile: async (file: File, dataOrigin: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("data_origin", dataOrigin);
    form.append("run_detection", "true");
    return request<{ batch: IngestionBatch; detection: Record<string, unknown> }>(
      "/api/ingestion/upload",
      { method: "POST", body: form }
    );
  },
  listBatches: () => request<IngestionBatch[]>("/api/ingestion/batches"),
  listEvents: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ total: number; items: CanonicalEvent[] }>(`/api/events?${qs.toString()}`);
  },

  // Rules & Tuning
  listRules: () => request<DetectionRule[]>("/api/rules"),
  toggleRule: (ruleId: string, enabled: boolean) =>
    request<DetectionRule>(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),
  runRules: () => request<Record<string, unknown>>("/api/rules/run", { method: "POST" }),
  getCompatibility: () => request<Record<string, unknown>>("/api/rules/compatibility"),
  listTuning: () => request<TuningRule[]>("/api/tuning"),
  createTuning: (payload: {
    name: string;
    target_rule_id: string;
    reason: string;
    conditions: Record<string, unknown>;
  }) =>
    request<TuningRule>("/api/tuning", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  // Alerts & Correlations
  listAlerts: (params?: Record<string, string | boolean | undefined>) => {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== "") qs.set(k, String(v));
      });
    }
    return request<DetectionAlert[]>(`/api/alerts?${qs.toString()}`);
  },
  updateAlert: (alertUid: string, payload: { status?: string; analyst_notes?: string }) =>
    request<DetectionAlert>(`/api/alerts/${encodeURIComponent(alertUid)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  listCorrelations: () => request<CorrelationIncident[]>("/api/correlations"),

  // Threat Hunting
  listHypotheses: () => request<HuntHypothesis[]>("/api/hunting/hypotheses"),
  runHypothesis: (hypothesisId: string) =>
    request<HuntResult>(`/api/hunting/hypotheses/${encodeURIComponent(hypothesisId)}/run`, {
      method: "POST",
    }),
  runHuntQuery: (payload: Record<string, unknown>) =>
    request<HuntResult>("/api/hunting/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  listHuntHistory: () => request<HuntExecution[]>("/api/hunting/history"),

  // Cases & Reports
  listCases: () => request<InvestigationCase[]>("/api/cases"),
  createCase: (payload: {
    title: string;
    description: string;
    severity: string;
    alert_uids?: string[];
    correlation_uid?: string;
  }) =>
    request<InvestigationCase>("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  updateCase: (caseId: number, payload: { status?: string; conclusion?: string }) =>
    request<InvestigationCase>(`/api/cases/${caseId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  addCaseNote: (caseId: number, content: string) =>
    request<unknown>(`/api/cases/${caseId}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ author: "SOC Analyst", content }),
    }),
  listReports: () => request<ReportRecord[]>("/api/reports"),
  generateReport: (caseId: number, reportFormat: "markdown" | "html" | "json") =>
    request<ReportRecord>("/api/reports/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_id: caseId, report_format: reportFormat }),
    }),

  // MITRE
  getMitreMatrix: () => request<MitreMatrixResponse>("/api/mitre/matrix"),
};
