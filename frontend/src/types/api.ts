export type DataOrigin = "live_windows" | "offline_evtx" | "replayed_dataset" | "synthetic" | "mixed";

export interface HealthResponse {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  host: string;
  port: number;
  platform: string;
  python_version: string;
  is_admin: boolean;
  collector_running: boolean;
  counts: {
    events: number;
    alerts: number;
    rules: number;
  };
}

export interface DashboardSummary {
  kpis: {
    total_events: number;
    open_alerts: number;
    suppressed_alerts: number;
    correlations: number;
    open_cases: number;
    hunts_executed: number;
    active_rules: number;
    total_rules: number;
  };
  events_by_origin: Record<string, number>;
  events_by_source: Record<string, number>;
  alerts_by_severity: Record<string, number>;
  top_hosts: { hostname: string; count: number }[];
  top_rules: { rule_title: string; count: number }[];
  timeline: { bucket: string; events: number; alerts: number }[];
}

export interface CanonicalEvent {
  event_uid: string;
  timestamp: string;
  ingested_at: string;
  event_id: number;
  source: string;
  channel: string;
  hostname: string;
  username: string | null;
  process_name: string | null;
  process_path: string | null;
  normalized_process_path: string | null;
  process_id: number | null;
  parent_process_name: string | null;
  command_line: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port: number | null;
  file_path: string | null;
  file_hashes: Record<string, string>;
  registry_path: string | null;
  dns_query: string | null;
  logon_type: string | null;
  data_origin: DataOrigin;
  dataset_label: string | null;
  mitre_techniques: string[];
  provider_fields: Record<string, unknown>;
  raw_event: Record<string, unknown>;
}

export interface CollectorChannelHealth {
  channel: string;
  status: string;
  last_poll_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  consecutive_failures: number;
  events_ingested: number;
  last_record_id: number;
}

export interface CollectorStatus {
  running: boolean;
  poll_seconds: number;
  batch_limit: number;
  is_admin: boolean;
  channels: CollectorChannelHealth[];
}

export interface DatasetInfo {
  dataset_name: string;
  category: string;
  format: string;
  size_bytes: number;
  title: string;
  description: string;
  data_origin: DataOrigin;
  expected_detections: string[];
}

export interface IngestionBatch {
  id: number;
  source_type: string;
  source_name: string;
  data_origin: string;
  total_records: number;
  ingested_count: number;
  duplicate_count: number;
  error_count: number;
  status: string;
  started_at: string;
  completed_at: string | null;
}

export interface DetectionRule {
  rule_id: string;
  title: string;
  description: string;
  author: string;
  status: string;
  version: string;
  severity: string;
  enabled: boolean;
  file_path: string;
  logsource: Record<string, unknown>;
  mitre_techniques: string[];
  mitre_tactics: string[];
  false_positives: string[];
  investigation_steps: string[];
  required_telemetry: string[];
  is_valid: boolean;
  validation_error: string | null;
  hit_count: number;
  raw_yaml?: string;
}

export interface RiskFactor {
  factor: string;
  value: number;
  detail: string;
}

export interface DetectionAlert {
  alert_uid: string;
  rule_id: string;
  rule_title: string;
  severity: string;
  confidence: string;
  status: string;
  event_uid: string;
  related_event_uids: string[];
  hostname: string;
  username: string | null;
  data_origin: DataOrigin;
  mitre_techniques: string[];
  mitre_tactics: string[];
  risk_score: number;
  risk_breakdown: {
    final_score: number;
    factors: RiskFactor[];
    formula?: string;
  };
  matched_fields: Record<string, unknown>;
  summary: string;
  suppressed: boolean;
  suppression_reason: string | null;
  analyst_notes: string | null;
  correlation_id: string | null;
  case_id: number | null;
  event_timestamp: string;
  created_at: string;
}

export interface CorrelationIncident {
  correlation_uid: string;
  rule_name: string;
  title: string;
  description: string;
  hostname: string;
  username: string | null;
  severity: string;
  risk_score: number;
  alert_uids: string[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  data_origin: string;
  first_seen: string;
  last_seen: string;
}

export interface TuningRule {
  tuning_id: string;
  name: string;
  target_rule_id: string;
  reason: string;
  author: string;
  conditions: Record<string, unknown>;
  enabled: boolean;
  match_count: number;
  created_at: string;
}

export interface HuntHypothesis {
  hypothesis_id: string;
  title: string;
  description: string;
  rationale: string;
  mitre_techniques: string[];
  mitre_tactics: string[];
  data_sources: string[];
  query_params: Record<string, unknown>;
  expected_fp: string[];
  investigation_guidance: string[];
}

export interface HuntResult {
  hunt_uid: string;
  matched_count: number;
  events: CanonicalEvent[];
  summary_by_host: Record<string, number>;
  summary_by_event_id: Record<string, number>;
  executed_at: string;
}

export interface HuntExecution {
  hunt_uid: string;
  hypothesis_id: string | null;
  title: string;
  matched_count: number;
  executed_by: string;
  findings_summary: string | null;
  executed_at: string;
}

export interface InvestigationCase {
  id: number;
  case_uid: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  assignee: string;
  hostname: string | null;
  username: string | null;
  risk_score: number;
  mitre_techniques: string[];
  conclusion: string | null;
  recommendations: string[];
  created_at: string;
  notes: { id: number; author: string; content: string; created_at: string }[];
  timeline_entries: {
    id: number;
    event_time: string;
    entry_type: string;
    title: string;
    details: string;
    event_uid: string | null;
    alert_uid: string | null;
    mitre_technique: string | null;
    data_origin: string;
  }[];
}

export interface ReportRecord {
  report_uid: string;
  case_id: number;
  title: string;
  report_format: string;
  file_path: string;
  generated_at: string;
}

export interface MitreMatrixResponse {
  tactic_order: string[];
  columns: Record<
    string,
    {
      technique_id: string;
      name: string;
      tactic: string;
      description: string;
      rule_count: number;
      alert_count: number;
      covered: boolean;
      rules: { rule_id: string; title: string; severity: string }[];
    }[]
  >;
  summary: {
    total_catalog_techniques: number;
    covered_techniques: number;
    coverage_percent: number;
    total_active_alerts_mapped: number;
  };
}
