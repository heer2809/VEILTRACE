import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  BrainCircuit,
  Info,
  Layers,
  Scale,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type {
  InvestigationDetail,
  InvestigationSummary,
  ModelEvaluationResponse,
} from "../types/api";
import {
  ClassificationBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  RiskBadge,
} from "../components/StateViews";

export const ExplainableAI: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedIdParam = searchParams.get("id");

  const [cases, setCases] = useState<InvestigationSummary[]>([]);
  const [detail, setDetail] = useState<InvestigationDetail | null>(null);
  const [modelInfo, setModelInfo] = useState<ModelEvaluationResponse["models"]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);

    Promise.all([api.listInvestigations(), api.getModelInfo()])
      .then(async ([invRes, modRes]) => {
        if (!active) return;
        setCases(invRes.items);
        setModelInfo(modRes.models);

        const targetId = selectedIdParam || (invRes.items[0]?.id ? String(invRes.items[0].id) : null);
        if (targetId) {
          const exp = await api.getExplanation(targetId);
          if (active) setDetail(exp);
        } else {
          setDetail(null);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load XAI explanation");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [selectedIdParam]);

  if (loading) return <LoadingState message="Computing SHAP / feature attribution explanations..." />;
  if (error) return <ErrorState message={error} />;

  if (cases.length === 0) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">
            Explainable AI Investigation
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Inspect feature contributions, global model weights, and separate evidence scoring.
          </p>
        </div>
        <EmptyState
          title="No Investigations Available to Explain"
          description="Submit a URL or email first so VEILTRACE can compute feature-level SHAP/linear attributions and evidence fusion breakdowns."
          action={
            <div className="flex gap-3">
              <Link to="/url" className="vt-btn-primary text-xs">
                Analyze URL
              </Link>
              <Link to="/email" className="vt-btn-secondary text-xs">
                Analyze Email
              </Link>
            </div>
          }
        />
      </div>
    );
  }

  const activeModel = modelInfo.find((m) => m.task_type === detail?.target_type && m.is_active);
  const globalImp = (activeModel?.metrics?.global_feature_importance || []).slice(0, 10);
  const contribs = detail?.explanation?.top_ml_contributions || [];
  const breakdown = detail?.explanation?.risk_breakdown;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">
            Explainable AI Investigation
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Distinguish statistical ML confidence from deterministic heuristics and final risk aggregation.
          </p>
        </div>

        <div className="w-full md:w-80">
          <label htmlFor="case-select" className="sr-only">
            Select investigation
          </label>
          <select
            id="case-select"
            value={detail ? String(detail.id) : ""}
            onChange={(e) => setSearchParams({ id: e.target.value })}
            className="vt-input text-xs font-mono"
          >
            {cases.map((c) => (
              <option key={c.id} value={String(c.id)}>
                {c.case_ref} [{c.target_type.toUpperCase()}] {c.subject_or_domain || c.target_summary.slice(0, 32)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {detail && (
        <div className="space-y-6">
          {/* Plain-Language Explanation */}
          <div className="vt-panel p-5 border-violet-500/30 bg-gradient-to-br from-[#0b1222] to-[#11152c]">
            <div className="flex items-start gap-3">
              <BrainCircuit className="w-5 h-5 text-violet-400 shrink-0 mt-0.5" />
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-violet-200 uppercase tracking-wider">
                    Plain-Language Assessment
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {detail.case_ref} &bull; {detail.explanation.ml_method}
                  </span>
                </div>
                <p className="text-sm text-slate-200 leading-relaxed">
                  {detail.explanation.plain_language_summary}
                </p>
              </div>
            </div>
          </div>

          {/* 4 Separate Decision Dimensions */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">1. ML Model Output</div>
              <div className="mt-2">
                <ClassificationBadge label={detail.ml_label} confidence={detail.ml_confidence} />
              </div>
              <p className="text-[11px] text-slate-500 mt-2">
                Probability estimate from {detail.model_version_tag}; not standalone proof.
              </p>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">2. Heuristic Rule Score</div>
              <div className="mt-1.5 text-xl font-bold font-mono text-amber-300">
                {detail.heuristic_score.toFixed(1)} <span className="text-xs text-slate-500">/ 100</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-1">
                {detail.heuristic_indicators.length} deterministic rule(s) matched.
              </p>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">3. External Reputation</div>
              <div className="mt-1.5 font-mono text-sm font-semibold text-slate-200">
                {detail.external_reputation_score !== null
                  ? `${detail.external_reputation_score.toFixed(1)} / 100`
                  : "Unknown / Not Queried"}
              </div>
              <p className="text-[11px] text-slate-500 mt-1">
                Status: {detail.external_reputation_status}
              </p>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">4. Final Risk Score</div>
              <div className="mt-1.5 flex items-center gap-2.5">
                <span className="text-xl font-bold font-mono text-slate-100">
                  {detail.final_risk_score.toFixed(1)}
                </span>
                <RiskBadge level={detail.risk_level} size="md" />
              </div>
              <p className="text-[11px] text-slate-500 mt-1">{detail.threat_category}</p>
            </div>
          </div>

          {/* Risk Aggregation Formula Transparency */}
          {breakdown && (
            <div className="vt-panel p-5 space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Scale className="w-4 h-4 text-cyan-400" />
                Evidence Aggregation Weights
              </div>
              <p className="text-xs text-slate-400">{breakdown.note}</p>
              <div className="flex flex-wrap gap-3 pt-1">
                {Object.entries(breakdown.weights_used).map(([k, w]) => (
                  <span
                    key={k}
                    className="px-3 py-1 rounded-md bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-300"
                  >
                    {k}: {(w * 100).toFixed(1)}%
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Local SHAP Contributions + Global Feature Importance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-200">
                  Per-Prediction Feature Contributions
                </h2>
                <p className="text-[11px] text-slate-400">
                  Positive values push toward phishing; negative values shift toward legitimate.
                </p>
              </div>
              {contribs.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No individual ML contributions available (model unavailable or zero attribution).
                </p>
              ) : (
                <>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={contribs} layout="vertical" margin={{ left: 10, right: 16 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis type="number" stroke="#64748b" fontSize={11} />
                        <YAxis
                          type="category"
                          dataKey="feature"
                          stroke="#94a3b8"
                          fontSize={10}
                          width={165}
                        />
                        <ReferenceLine x={0} stroke="#475569" />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0b1222",
                            borderColor: "#1e2d4a",
                            fontSize: "12px",
                          }}
                        />
                        <Bar dataKey="contribution" name="Attribution">
                          {contribs.map((entry, idx) => (
                            <Cell
                              key={`cell-${idx}`}
                              fill={entry.contribution >= 0 ? "#fb7185" : "#34d399"}
                            />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="space-y-1.5 max-h-48 overflow-y-auto">
                    {contribs.map((c, idx) => (
                      <div
                        key={idx}
                        className="vt-panel-muted px-3 py-2 text-xs flex items-center justify-between gap-2"
                      >
                        <div>
                          <span className="text-slate-200 font-medium">{c.feature}</span>
                          <span className="text-slate-500 font-mono ml-2">
                            (val={String(c.value)})
                          </span>
                        </div>
                        <span
                          className={`font-mono font-semibold ${
                            c.contribution >= 0 ? "text-rose-300" : "text-emerald-300"
                          }`}
                        >
                          {c.contribution >= 0 ? `+${c.contribution}` : c.contribution}
                        </span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>

            <div className="vt-panel p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  <Layers className="w-4 h-4 text-violet-400" />
                  Global Model Feature Importance ({detail.target_type.toUpperCase()})
                </h2>
                <p className="text-[11px] text-slate-400">
                  Top features learned across the entire training corpus for {activeModel?.algorithm || "active model"}.
                </p>
              </div>
              {globalImp.length === 0 ? (
                <p className="text-xs text-slate-500">Global feature importance unavailable.</p>
              ) : (
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={globalImp} layout="vertical" margin={{ left: 10, right: 16 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" stroke="#64748b" fontSize={11} />
                      <YAxis
                        type="category"
                        dataKey="feature"
                        stroke="#94a3b8"
                        fontSize={10}
                        width={175}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0b1222",
                          borderColor: "#1e2d4a",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="importance" fill="#8b5cf6" radius={[0, 4, 4, 0]} name="Importance" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Separate Heuristic Evidence & Limitations */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                Separate Heuristic Rules (Non-ML)
              </h2>
              {detail.heuristic_indicators.length === 0 ? (
                <p className="text-xs text-slate-400">No deterministic heuristic rules triggered.</p>
              ) : (
                <div className="space-y-2">
                  {detail.heuristic_indicators.map((ind) => (
                    <div key={ind.rule_id} className="vt-panel-muted p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-200">{ind.title}</span>
                        <RiskBadge level={ind.severity} />
                      </div>
                      <p className="text-[11px] text-slate-400">{ind.evidence}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="vt-panel p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <Info className="w-4 h-4 text-cyan-400" />
                Limitations &amp; Epistemic Caveats
              </h2>
              <ul className="space-y-2 text-xs text-slate-300">
                {detail.limitations.map((lim, i) => (
                  <li key={i} className="vt-panel-muted p-3 flex items-start gap-2 leading-relaxed">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span>{lim}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
