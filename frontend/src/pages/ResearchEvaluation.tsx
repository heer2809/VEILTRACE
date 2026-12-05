import React, { useEffect, useState } from "react";
import { BarChart3, CheckCircle2, Database, Download, FlaskConical } from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type { ModelEvaluationResponse } from "../types/api";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";

export const ResearchEvaluation: React.FC = () => {
  const [data, setData] = useState<ModelEvaluationResponse | null>(null);
  const [selectedTask, setSelectedTask] = useState<"url" | "email">("url");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    api
      .getModelMetrics()
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load model metrics"))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) return <LoadingState message="Loading reproducible model evaluation report..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  const models = data?.models || [];
  if (models.length === 0) {
    return (
      <EmptyState
        title="No Evaluated Models Found"
        description="Run the ML training pipeline (python -m app.ml.train) to generate held-out evaluation metrics, ROC/PR curves, and ablation benchmarks."
      />
    );
  }

  const current = models.find((m) => m.task_type === selectedTask && m.is_active) || models[0];
  const m = current.metrics;
  const cm = m.confusion_matrix || [
    [0, 0],
    [0, 0],
  ];

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(current, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veiltrace_${current.task_type}_evaluation_${current.version_tag}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">
            Research &amp; Model Evaluation
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Held-out test benchmarks, dataset provenance, threshold trade-offs, and feature-group ablations.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setSelectedTask("url")}
            className={selectedTask === "url" ? "vt-btn-primary text-xs" : "vt-btn-secondary text-xs"}
          >
            URL Classifier
          </button>
          <button
            type="button"
            onClick={() => setSelectedTask("email")}
            className={selectedTask === "email" ? "vt-btn-primary text-xs" : "vt-btn-secondary text-xs"}
          >
            Email Classifier
          </button>
          <button type="button" onClick={handleExportJson} className="vt-btn-secondary text-xs">
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Dataset Provenance Card */}
      {current.dataset && (
        <div className="vt-panel p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Database className="w-4 h-4 text-cyan-400" />
              Dataset Provenance: {current.dataset.name}
            </h2>
            <span className="font-mono text-[11px] text-violet-300">
              {current.version_tag} &bull; {current.algorithm}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="vt-panel-muted p-3">
              <div className="text-[10px] uppercase text-slate-500">Sources</div>
              <div className="text-slate-200 mt-1">{current.dataset.source}</div>
            </div>
            <div className="vt-panel-muted p-3">
              <div className="text-[10px] uppercase text-slate-500">License &amp; Terms</div>
              <div className="text-slate-200 mt-1">{current.dataset.license_info}</div>
            </div>
            <div className="vt-panel-muted p-3">
              <div className="text-[10px] uppercase text-slate-500">Class Distribution (n={current.dataset.record_count})</div>
              <div className="font-mono text-slate-200 mt-1">
                Phishing: {current.dataset.class_distribution.phishing ?? 0} | Legitimate:{" "}
                {current.dataset.class_distribution.legitimate ?? 0}
              </div>
            </div>
          </div>
          <p className="text-[11px] text-slate-400">
            <span className="font-mono text-slate-500">SHA-256: {current.dataset.sha256_hash}</span> &mdash;{" "}
            {current.dataset.notes}
          </p>
        </div>
      )}

      {/* Held-Out Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          ["Precision", m.precision],
          ["Recall", m.recall],
          ["F1-Score", m.f1],
          ["Accuracy", m.accuracy],
          ["ROC-AUC", m.roc_auc],
          ["PR-AUC", m.pr_auc],
        ].map(([label, val]) => (
          <div key={String(label)} className="vt-panel p-4">
            <div className="text-[11px] text-slate-400">{label}</div>
            <div className="mt-1.5 text-xl font-bold font-mono text-cyan-300">
              {typeof val === "number" ? (val * 100).toFixed(2) + "%" : "N/A"}
            </div>
          </div>
        ))}
      </div>

      {/* ROC Curve + Confusion Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="vt-panel p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-slate-200 mb-1">ROC &amp; Precision-Recall Curves</h2>
          <p className="text-[11px] text-slate-400 mb-4">
            Evaluated strictly on held-out test split (seed={String(current.params.seed ?? 42)})
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="h-56">
              <div className="text-[11px] text-slate-400 mb-1 font-mono">ROC Curve (FPR vs TPR)</div>
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={m.roc_curve}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="fpr" stroke="#64748b" fontSize={10} type="number" domain={[0, 1]} />
                  <YAxis stroke="#64748b" fontSize={10} domain={[0, 1]} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1222", borderColor: "#1e2d4a", fontSize: "11px" }} />
                  <Line type="monotone" dataKey="tpr" stroke="#38bdf8" dot={false} strokeWidth={2} name="TPR" />
                </LineChart>
              </ResponsiveContainer>
            </div>
            <div className="h-56">
              <div className="text-[11px] text-slate-400 mb-1 font-mono">PR Curve (Recall vs Precision)</div>
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={m.pr_curve}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="recall" stroke="#64748b" fontSize={10} type="number" domain={[0, 1]} />
                  <YAxis stroke="#64748b" fontSize={10} domain={[0, 1]} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1222", borderColor: "#1e2d4a", fontSize: "11px" }} />
                  <Line type="monotone" dataKey="precision" stroke="#a78bfa" dot={false} strokeWidth={2} name="Precision" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        <div className="vt-panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Held-Out Confusion Matrix</h2>
          <div className="grid grid-cols-2 gap-3 text-center">
            <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
              <div className="text-[10px] uppercase text-emerald-300">True Negative (Legit)</div>
              <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{cm[0][0]}</div>
            </div>
            <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/30">
              <div className="text-[10px] uppercase text-amber-300">False Positive</div>
              <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{cm[0][1]}</div>
            </div>
            <div className="p-4 rounded-lg bg-rose-500/10 border border-rose-500/30">
              <div className="text-[10px] uppercase text-rose-300">False Negative</div>
              <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{cm[1][0]}</div>
            </div>
            <div className="p-4 rounded-lg bg-cyan-500/10 border border-cyan-500/30">
              <div className="text-[10px] uppercase text-cyan-300">True Positive (Phish)</div>
              <div className="text-2xl font-bold font-mono text-slate-100 mt-1">{cm[1][1]}</div>
            </div>
          </div>
          <p className="text-[11px] text-slate-400">
            Split: {String(current.params.split_strategy || "Stratified train/val/test")} (train={String(current.params.train_count)}, val={String(current.params.val_count)}, test={String(current.params.test_count)}).
          </p>
        </div>
      </div>

      {/* Baseline Comparison & Ablation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="vt-panel p-5 space-y-3 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-cyan-400" />
            Baseline Model Comparison
          </h2>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="pb-2">Algorithm</th>
                <th className="pb-2">Prec</th>
                <th className="pb-2">Rec</th>
                <th className="pb-2">F1</th>
                <th className="pb-2">PR-AUC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {(m.baseline_comparison || []).map((row) => (
                <tr key={row.algorithm} className={row.selected ? "bg-cyan-500/5" : ""}>
                  <td className="py-2.5 font-sans text-slate-200 flex items-center gap-1.5">
                    {row.selected && <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400" />}
                    {row.algorithm}
                  </td>
                  <td className="py-2.5">{(row.precision * 100).toFixed(1)}%</td>
                  <td className="py-2.5">{(row.recall * 100).toFixed(1)}%</td>
                  <td className="py-2.5 text-cyan-300">{(row.f1 * 100).toFixed(1)}%</td>
                  <td className="py-2.5">{row.pr_auc ? (row.pr_auc * 100).toFixed(1) + "%" : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="vt-panel p-5 space-y-3 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-violet-400" />
            Feature-Group Ablation Study
          </h2>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="pb-2">Feature Subset</th>
                <th className="pb-2">Prec</th>
                <th className="pb-2">Rec</th>
                <th className="pb-2">F1</th>
                <th className="pb-2">ROC-AUC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {(m.ablation_results || []).map((row) => (
                <tr key={row.experiment}>
                  <td className="py-2.5 font-sans text-slate-200">{row.experiment}</td>
                  <td className="py-2.5">{(row.precision * 100).toFixed(1)}%</td>
                  <td className="py-2.5">{(row.recall * 100).toFixed(1)}%</td>
                  <td className="py-2.5 text-violet-300">{(row.f1 * 100).toFixed(1)}%</td>
                  <td className="py-2.5">{row.roc_auc ? (row.roc_auc * 100).toFixed(1) + "%" : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Threshold Sweep & Error Analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="vt-panel p-5 space-y-3 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-200">Threshold Sensitivity Analysis</h2>
          <table className="w-full text-left text-xs font-mono">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="pb-2">Threshold</th>
                <th className="pb-2">Precision</th>
                <th className="pb-2">Recall</th>
                <th className="pb-2">F1</th>
                <th className="pb-2">FPR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {m.threshold_analysis.map((t) => (
                <tr key={t.threshold} className={t.threshold === 0.5 ? "bg-slate-800/40" : ""}>
                  <td className="py-2">{t.threshold.toFixed(2)}</td>
                  <td className="py-2">{(t.precision * 100).toFixed(1)}%</td>
                  <td className="py-2">{(t.recall * 100).toFixed(1)}%</td>
                  <td className="py-2 text-cyan-300">{(t.f1 * 100).toFixed(1)}%</td>
                  <td className="py-2 text-amber-300">{(t.false_positive_rate * 100).toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="vt-panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">False Positive &amp; False Negative Samples</h2>
          <div className="space-y-3 text-xs">
            <div>
              <div className="text-[11px] font-medium text-amber-300 mb-1">
                False Positives ({m.error_analysis.false_positives_sample.length} sampled)
              </div>
              {m.error_analysis.false_positives_sample.length === 0 ? (
                <p className="text-slate-500">Zero false positives on held-out test split.</p>
              ) : (
                <div className="space-y-1.5">
                  {m.error_analysis.false_positives_sample.slice(0, 4).map((fp, i) => (
                    <div key={i} className="vt-panel-muted p-2 font-mono text-[11px] text-slate-300 truncate">
                      p={String(fp.predicted_prob)} | {String(fp.sample)}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="text-[11px] font-medium text-rose-300 mb-1">
                False Negatives ({m.error_analysis.false_negatives_sample.length} sampled)
              </div>
              {m.error_analysis.false_negatives_sample.length === 0 ? (
                <p className="text-slate-500">Zero false negatives on held-out test split.</p>
              ) : (
                <div className="space-y-1.5">
                  {m.error_analysis.false_negatives_sample.slice(0, 4).map((fn, i) => (
                    <div key={i} className="vt-panel-muted p-2 font-mono text-[11px] text-slate-300 truncate">
                      p={String(fn.predicted_prob)} | {String(fn.sample)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
