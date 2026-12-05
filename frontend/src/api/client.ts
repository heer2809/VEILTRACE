import type {
  AwarenessScenario,
  AwarenessSubmitResponse,
  DashboardSummary,
  DomainInspectionResponse,
  HealthResponse,
  IndicatorExplorerResponse,
  InvestigationDetail,
  InvestigationSummary,
  ModelEvaluationResponse,
  ReportMetadata,
  SettingsResponse,
} from "../types/api";

const API_BASE = "";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      ...(options?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(options?.headers || {}),
    },
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new ApiError(res.status, detail);
  }

  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),

  getDashboardSummary: () => request<DashboardSummary>("/api/v1/dashboard/summary"),

  analyzeUrl: (payload: { url: string; trace_redirects: boolean }) =>
    request<InvestigationDetail>("/api/v1/analyze/url", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  analyzeEmailText: (payload: { raw_email: string; store_raw_content?: boolean }) =>
    request<InvestigationDetail>("/api/v1/analyze/email", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  analyzeEmailUpload: (file: File, storeRawContent = false) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("store_raw_content", String(storeRawContent));
    return request<InvestigationDetail>("/api/v1/analyze/email/upload", {
      method: "POST",
      body: fd,
    });
  },

  listInvestigations: (params?: {
    target_type?: string;
    risk_level?: string;
    ml_label?: string;
    search?: string;
  }) => {
    const q = new URLSearchParams();
    if (params?.target_type) q.set("target_type", params.target_type);
    if (params?.risk_level) q.set("risk_level", params.risk_level);
    if (params?.ml_label) q.set("ml_label", params.ml_label);
    if (params?.search) q.set("search", params.search);
    const qs = q.toString();
    return request<{ items: InvestigationSummary[]; total: number }>(
      `/api/v1/investigations${qs ? `?${qs}` : ""}`
    );
  },

  getInvestigation: (id: number | string) =>
    request<InvestigationDetail>(`/api/v1/investigations/${id}`),

  deleteInvestigation: (id: number) =>
    request<{ deleted: boolean; id: number }>(`/api/v1/investigations/${id}`, {
      method: "DELETE",
    }),

  getExplanation: (id: number | string) =>
    request<InvestigationDetail>(`/api/v1/explain/${id}`),

  listIndicators: (params?: {
    indicator_type?: string;
    risk_level?: string;
    ml_label?: string;
    search?: string;
  }) => {
    const q = new URLSearchParams();
    if (params?.indicator_type) q.set("indicator_type", params.indicator_type);
    if (params?.risk_level) q.set("risk_level", params.risk_level);
    if (params?.ml_label) q.set("ml_label", params.ml_label);
    if (params?.search) q.set("search", params.search);
    const qs = q.toString();
    return request<IndicatorExplorerResponse>(`/api/v1/indicators${qs ? `?${qs}` : ""}`);
  },

  inspectDomain: (domain: string) =>
    request<DomainInspectionResponse>("/api/v1/domain/inspect", {
      method: "POST",
      body: JSON.stringify({ domain }),
    }),

  getModelMetrics: () => request<ModelEvaluationResponse>("/api/v1/model/metrics"),

  getModelInfo: () => request<{ models: ModelEvaluationResponse["models"] }>("/api/v1/model/info"),

  listAwarenessScenarios: () =>
    request<{
      scenarios: AwarenessScenario[];
      stats: { total_attempts: number; total_correct: number; accuracy_pct: number };
    }>("/api/v1/awareness/scenarios"),

  submitAwarenessAnswer: (payload: { scenario_id: string; selected_option_id: string }) =>
    request<AwarenessSubmitResponse>("/api/v1/awareness/submit", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listReports: () => request<{ reports: ReportMetadata[] }>("/api/v1/reports"),

  generateReport: (payload: { investigation_id: number; report_format: "pdf" | "csv" }) =>
    request<ReportMetadata>("/api/v1/reports/generate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getReportDownloadUrl: (reportId: number) => `/api/v1/reports/${reportId}/download`,

  getSettings: () => request<SettingsResponse>("/api/v1/settings"),

  updateSettings: (payload: Record<string, unknown>) =>
    request<SettingsResponse>("/api/v1/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  purgeData: (mode: "expired" | "all") =>
    request<{ purged_investigations: number; redacted_raw_bodies: number; message: string }>(
      `/api/v1/settings/purge?mode=${mode}`,
      { method: "POST" }
    ),
};
