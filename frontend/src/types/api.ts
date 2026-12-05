export type RiskLevel = "Informational" | "Low" | "Medium" | "High" | "Critical";

export interface ModelStatusSummary {
  task_type: string;
  available: boolean;
  version_tag: string | null;
  algorithm: string | null;
  trained_at: string | null;
}

export interface HealthResponse {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  database_connected: boolean;
  models: ModelStatusSummary[];
  uptime_seconds: number;
  timestamp: string;
}

export interface RiskWeightsConfig {
  ml_weight: number;
  heuristic_weight: number;
  reputation_weight: number;
}

export interface SettingsResponse {
  store_raw_email: boolean;
  retention_days: number;
  allow_active_url_redirect_trace: boolean;
  risk_weights: RiskWeightsConfig;
  integrations: Record<string, string>;
  database_backend: string;
  max_email_upload_bytes: number;
}

export interface HeuristicIndicator {
  rule_id: string;
  category: string;
  severity: RiskLevel;
  title: string;
  evidence: string;
  score_contribution: number;
  provenance: string;
}

export interface FeatureContribution {
  feature: string;
  value: string | number;
  contribution: number;
  direction: "phishing" | "legitimate" | "neutral";
  interpretation: string;
}

export interface InvestigationSummary {
  id: number;
  case_ref: string;
  target_type: "url" | "email";
  target_summary: string;
  subject_or_domain: string;
  ml_label: string;
  ml_confidence: number | null;
  heuristic_score: number;
  final_risk_score: number;
  risk_level: RiskLevel;
  threat_category: string;
  created_at: string;
}

export interface InvestigationDetail {
  id: number;
  case_ref: string;
  target_type: "url" | "email";
  target_summary: string;
  subject_or_domain: string;
  raw_content_redacted: string | null;
  status: string;
  created_at: string;
  expires_at: string | null;
  ml_label: string;
  ml_confidence: number | null;
  ml_available: boolean;
  heuristic_score: number;
  external_reputation_status: string;
  external_reputation_score: number | null;
  final_risk_score: number;
  risk_level: RiskLevel;
  threat_category: string;
  model_version_tag: string;
  parsed_data: Record<string, unknown>;
  heuristic_indicators: HeuristicIndicator[];
  explanation: {
    plain_language_summary: string;
    ml_method: string;
    top_ml_contributions: FeatureContribution[];
    heuristic_summary: string;
    risk_breakdown: {
      ml_component: number | null;
      heuristic_component: number;
      reputation_component: number | null;
      weights_used: Record<string, number>;
      note: string;
    };
  };
  limitations: string[];
  indicators: Array<{
    id: number;
    indicator_type: string;
    value: string;
    normalized_value: string;
    source_provenance: string;
    risk_hint: string;
  }>;
}

export interface DashboardSummary {
  total_investigations: number;
  total_emails_analysed: number;
  total_urls_analysed: number;
  phishing_count: number;
  legitimate_count: number;
  unknown_count: number;
  high_risk_findings: number;
  detection_trends: Array<{
    date: string;
    phishing: number;
    legitimate: number;
    high_risk: number;
  }>;
  threat_categories: Array<{
    category: string;
    count: number;
  }>;
  recent_investigations: InvestigationSummary[];
  recent_activity: Array<{
    id: number;
    event_type: string;
    resource_type: string;
    summary: string;
    created_at: string;
  }>;
  models: ModelStatusSummary[];
  last_updated: string;
}

export interface DomainInspectionResponse {
  domain: string;
  dns: {
    status: string;
    a_records: string[];
    aaaa_records: string[];
    mx_records: string[];
    ns_records: string[];
    txt_records: string[];
    spf_present: boolean;
    dmarc_present: boolean;
    dmarc_policy: string | null;
    notes: string;
  };
  tls: {
    status: string;
    issuer: string | null;
    subject: string | null;
    not_before: string | null;
    not_after: string | null;
    days_remaining: number | null;
    san_count: number | null;
    notes: string;
  };
  rdap: {
    status: string;
    registrar: string | null;
    created_date: string | null;
    domain_age_days: number | null;
    notes: string;
  };
  reputation: {
    overall_status: string;
    providers: Array<{
      provider: string;
      status: string;
      summary: string;
      details: Record<string, unknown> | null;
    }>;
  };
}

export interface ModelEvaluationResponse {
  models: Array<{
    task_type: string;
    name: string;
    algorithm: string;
    version_tag: string;
    is_active: boolean;
    trained_at: string;
    dataset: {
      name: string;
      source: string;
      license_info: string;
      record_count: number;
      class_distribution: Record<string, number>;
      sha256_hash: string;
      notes: string;
    } | null;
    params: Record<string, unknown>;
    metrics: {
      precision: number;
      recall: number;
      f1: number;
      accuracy: number;
      roc_auc: number | null;
      pr_auc: number | null;
      confusion_matrix: number[][];
      threshold_analysis: Array<{
        threshold: number;
        precision: number;
        recall: number;
        f1: number;
        false_positive_rate: number;
      }>;
      roc_curve: Array<{ fpr: number; tpr: number }>;
      pr_curve: Array<{ recall: number; precision: number }>;
      global_feature_importance: Array<{ feature: string; importance: number }>;
      error_analysis: {
        false_positives_sample: Array<Record<string, unknown>>;
        false_negatives_sample: Array<Record<string, unknown>>;
      };
      ablation_results?: Array<{
        experiment: string;
        precision: number;
        recall: number;
        f1: number;
        roc_auc: number | null;
      }>;
      baseline_comparison?: Array<{
        algorithm: string;
        precision: number;
        recall: number;
        f1: number;
        accuracy: number;
        roc_auc: number | null;
        pr_auc: number | null;
        selected: boolean;
      }>;
    };
  }>;
}

export interface IndicatorExplorerResponse {
  indicators: Array<{
    id: number;
    investigation_id: number;
    case_ref: string;
    indicator_type: string;
    value: string;
    normalized_value: string;
    source_provenance: string;
    risk_hint: string;
    target_type: string;
    final_risk_level: RiskLevel;
    ml_label: string;
    created_at: string;
  }>;
  graph: {
    nodes: Array<{
      id: string;
      label: string;
      kind: "investigation" | "domain" | "url" | "email_address";
      risk_level?: string;
    }>;
    edges: Array<{
      source: string;
      target: string;
      relation: string;
    }>;
  };
}

export interface AwarenessScenario {
  id: string;
  title: string;
  category: string;
  difficulty: string;
  channel: "email" | "url";
  sender_display: string;
  sender_address: string;
  reply_to: string | null;
  subject: string;
  body_preview: string;
  displayed_link_text: string;
  actual_destination_url: string;
  question: string;
  options: Array<{ id: string; label: string }>;
}

export interface AwarenessSubmitResponse {
  scenario_id: string;
  is_correct: boolean;
  correct_option_id: string;
  explanation: string;
  red_flags: string[];
  score_delta: number;
  total_attempts: number;
  total_correct: number;
  accuracy_pct: number;
}

export interface ReportMetadata {
  id: number;
  investigation_id: number;
  case_ref: string;
  target_summary: string;
  report_format: "pdf" | "csv";
  file_name: string;
  model_version_tag: string;
  generated_at: string;
}
