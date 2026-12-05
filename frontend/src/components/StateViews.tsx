import React from "react";
import { AlertTriangle, Inbox, Loader2, ShieldAlert, ShieldCheck, Info } from "lucide-react";
import type { RiskLevel } from "../types/api";

export const RiskBadge: React.FC<{ level: RiskLevel | string; size?: "sm" | "md" }> = ({
  level,
  size = "sm",
}) => {
  const styles: Record<string, string> = {
    Critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    High: "bg-red-500/15 text-red-300 border-red-500/40",
    Medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    Low: "bg-cyan-500/15 text-cyan-300 border-cyan-500/35",
    Informational: "bg-slate-700/40 text-slate-300 border-slate-600/50",
  };
  const cls = styles[level] ?? styles.Informational;
  const pad = size === "md" ? "px-3 py-1 text-xs" : "px-2 py-0.5 text-[11px]";

  return (
    <span className={`inline-flex items-center gap-1 rounded-full border font-medium ${pad} ${cls}`}>
      {level === "Critical" || level === "High" ? (
        <ShieldAlert className="w-3 h-3" />
      ) : level === "Medium" ? (
        <AlertTriangle className="w-3 h-3" />
      ) : level === "Low" ? (
        <ShieldCheck className="w-3 h-3" />
      ) : (
        <Info className="w-3 h-3" />
      )}
      {level}
    </span>
  );
};

export const ClassificationBadge: React.FC<{ label: string; confidence?: number | null }> = ({
  label,
  confidence,
}) => {
  const normalized = label.toLowerCase();
  const isPhish = normalized === "phishing";
  const isLegit = normalized === "legitimate";
  const cls = isPhish
    ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
    : isLegit
    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
    : "bg-slate-700/40 text-slate-300 border-slate-600/50";

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-xs font-medium ${cls}`}>
      <span className="capitalize">{label}</span>
      {typeof confidence === "number" && (
        <span className="font-mono text-[11px] opacity-80">{(confidence * 100).toFixed(1)}%</span>
      )}
    </span>
  );
};

export const LoadingState: React.FC<{ message?: string }> = ({ message = "Loading telemetry..." }) => (
  <div className="vt-panel p-10 flex flex-col items-center justify-center text-center gap-3">
    <Loader2 className="w-6 h-6 text-cyan-400 animate-spin" />
    <p className="text-sm text-slate-400">{message}</p>
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="vt-panel p-10 flex flex-col items-center justify-center text-center gap-3 border-dashed border-slate-700/70">
    <div className="w-11 h-11 rounded-full bg-slate-800/80 border border-slate-700/70 flex items-center justify-center text-slate-400">
      <Inbox className="w-5 h-5" />
    </div>
    <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
    <p className="text-xs text-slate-400 max-w-md leading-relaxed">{description}</p>
    {action && <div className="mt-2">{action}</div>}
  </div>
);

export const ErrorState: React.FC<{ message: string; onRetry?: () => void }> = ({
  message,
  onRetry,
}) => (
  <div className="vt-panel p-6 border-rose-500/40 bg-rose-950/20 flex items-start justify-between gap-4">
    <div className="flex items-start gap-3">
      <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
      <div>
        <h4 className="text-sm font-semibold text-rose-200">Operation Failed</h4>
        <p className="text-xs text-rose-300/90 mt-1">{message}</p>
      </div>
    </div>
    {onRetry && (
      <button type="button" onClick={onRetry} className="vt-btn-secondary text-xs shrink-0">
        Retry
      </button>
    )}
  </div>
);
