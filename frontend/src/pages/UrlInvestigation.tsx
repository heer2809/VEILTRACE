import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  Globe,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api/client";
import type { InvestigationDetail } from "../types/api";
import {
  ClassificationBadge,
  ErrorState,
  LoadingState,
  RiskBadge,
} from "../components/StateViews";

const SAMPLE_URLS = [
  {
    label: "Suspicious Brand Lookalike",
    url: "http://login.microsoft-security-verify.xyz/auth/signin?session=98421&redirect=office",
  },
  {
    label: "IP-Based Credential Lure",
    url: "http://198.51.100.42:8080/paypal/webscr/verify-account",
  },
  {
    label: "Benign Documentation URL",
    url: "https://docs.python.org/3/library/email.parser.html",
  },
];

export const UrlInvestigation: React.FC = () => {
  const [urlInput, setUrlInput] = useState("");
  const [traceRedirects, setTraceRedirects] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationDetail | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.analyzeUrl({
        url: urlInput.trim(),
        trace_redirects: traceRedirects,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "URL analysis failed");
    } finally {
      setLoading(false);
    }
  };

  const parsed = result?.parsed_data as Record<string, any> | undefined;
  const redirectTrace = parsed?.redirect_trace as
    | {
        status: string;
        hops: Array<{ hop_number: number; url: string; hostname: string; status_code: number; location?: string }>;
        final_url?: string;
        cross_domain_redirect: boolean;
        notes: string;
      }
    | undefined;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">URL Investigation</h1>
        <p className="text-xs text-slate-400 mt-1">
          Decompose untrusted links into lexical features, structural indicators, and bounded SSRF-safe redirect hops without rendering active content.
        </p>
      </div>

      {/* Input Panel */}
      <form onSubmit={handleAnalyze} className="vt-panel p-5 space-y-4">
        <div>
          <label htmlFor="url-input" className="block text-xs font-medium text-slate-300 mb-2">
            Target URL (never opened in your browser)
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              id="url-input"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/auth/login"
              className="vt-input font-mono text-xs flex-1"
              required
            />
            <button type="submit" disabled={loading} className="vt-btn-primary shrink-0">
              <Link2 className="w-4 h-4" />
              {loading ? "Analyzing..." : "Investigate URL"}
            </button>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={traceRedirects}
              onChange={(e) => setTraceRedirects(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
            />
            <span>
              Trace HTTP redirects safely (SSRF-guarded, max 5 hops, 5s timeout, HEAD-only)
            </span>
          </label>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-500">Samples:</span>
            {SAMPLE_URLS.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => setUrlInput(s.url)}
                className="text-[11px] px-2.5 py-1 rounded-md bg-slate-800/70 hover:bg-slate-800 text-slate-300 border border-slate-700/70 transition-colors"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      </form>

      {loading && <LoadingState message="Extracting lexical signals and evaluating risk..." />}
      {error && <ErrorState message={error} />}

      {result && !loading && (
        <div className="space-y-6">
          {/* Score & Verdict Separation */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Case Reference</div>
              <div className="mt-1.5 font-mono text-sm font-semibold text-cyan-300">
                {result.case_ref}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">{result.threat_category}</div>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">ML Classification</div>
              <div className="mt-2">
                <ClassificationBadge label={result.ml_label} confidence={result.ml_confidence} />
              </div>
              <div className="mt-1.5 text-[11px] text-slate-500 font-mono">
                {result.model_version_tag}
              </div>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Heuristic Rule Score</div>
              <div className="mt-1.5 text-xl font-bold font-mono text-slate-100">
                {result.heuristic_score.toFixed(1)} <span className="text-xs text-slate-500">/ 100</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                {result.heuristic_indicators.length} rule(s) triggered
              </div>
            </div>

            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Final Aggregated Risk</div>
              <div className="mt-1.5 flex items-center gap-2.5">
                <span className="text-xl font-bold font-mono text-slate-100">
                  {result.final_risk_score.toFixed(1)}
                </span>
                <RiskBadge level={result.risk_level} size="md" />
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                Reputation: {result.external_reputation_status}
              </div>
            </div>
          </div>

          {/* Action Links */}
          <div className="flex flex-wrap gap-3">
            <Link to={`/explain?id=${result.id}`} className="vt-btn-primary text-xs">
              <BrainCircuit className="w-4 h-4" />
              Open Explainable AI Investigation
            </Link>
            {parsed?.registered_domain && !parsed?.is_ip_hostname && (
              <Link
                to={`/domain?domain=${encodeURIComponent(parsed.registered_domain)}`}
                className="vt-btn-secondary text-xs"
              >
                <Globe className="w-4 h-4" />
                Inspect Domain ({parsed.registered_domain})
              </Link>
            )}
          </div>

          {/* Structural Decomposition + Indicators */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                Parsed URL Structure
              </h2>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                {[
                  ["Scheme", parsed?.scheme],
                  ["Hostname", parsed?.hostname],
                  ["Registered Domain", parsed?.registered_domain],
                  ["Subdomain", parsed?.subdomain || "(none)"],
                  ["Public Suffix / TLD", parsed?.tld || "(none)"],
                  ["Port", parsed?.port ?? "Default"],
                  ["Path", parsed?.path],
                  ["Query Keys", parsed?.query_param_keys?.join(", ") || "(none)"],
                  ["Hostname Entropy", parsed?.features?.hostname_entropy],
                  ["URL Length", parsed?.features?.url_length],
                ].map(([label, val]) => (
                  <div key={String(label)} className="vt-panel-muted p-2.5">
                    <dt className="text-[10px] uppercase tracking-wider text-slate-500">{label}</dt>
                    <dd className="font-mono text-slate-200 mt-1 break-all">{String(val ?? "—")}</dd>
                  </div>
                ))}
              </dl>

              {redirectTrace && (
                <div className="pt-2 border-t border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-300">Bounded Redirect Trace</span>
                    <span className="font-mono text-[11px] text-cyan-300">{redirectTrace.status}</span>
                  </div>
                  <p className="text-[11px] text-slate-400">{redirectTrace.notes}</p>
                  {redirectTrace.hops.length > 0 && (
                    <div className="space-y-1.5">
                      {redirectTrace.hops.map((hop) => (
                        <div
                          key={hop.hop_number}
                          className="p-2 rounded bg-[#070d18] border border-slate-800 text-[11px] font-mono flex items-center gap-2"
                        >
                          <span className="text-cyan-400">#{hop.hop_number}</span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-200">
                            {hop.status_code}
                          </span>
                          <span className="truncate text-slate-300 flex-1">{hop.url}</span>
                          {hop.location && <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="vt-panel p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                Observed Heuristic Evidence
              </h2>
              {result.heuristic_indicators.length === 0 ? (
                <div className="vt-panel-muted p-4 flex items-center gap-3 text-xs text-emerald-300">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>No suspicious lexical or structural heuristic rules were triggered.</span>
                </div>
              ) : (
                <div className="space-y-2.5">
                  {result.heuristic_indicators.map((ind) => (
                    <div
                      key={ind.rule_id}
                      className="p-3 rounded-lg bg-[#080e1a] border border-slate-800/80 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-200">{ind.title}</span>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-mono text-[11px] text-amber-300">
                            +{ind.score_contribution}
                          </span>
                          <RiskBadge level={ind.severity} />
                        </div>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{ind.evidence}</p>
                      <div className="text-[10px] font-mono text-slate-500">
                        {ind.rule_id} &bull; {ind.category} &bull; {ind.provenance}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20 text-[11px] text-slate-400 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>{result.limitations[0]}</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
